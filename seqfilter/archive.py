"""Searching the gateway's archive and re-sending what was found.

The archive is one gzip file per hour (UTC): archive-YYYYMMDD-HH.log.gz. A search reads the hours
in a time range, keeps the lines matching a condition (the same rule language, compiled like the
gateway's own rules) and writes them to an export file. A re-send pipes an export through the
gateway program in batch mode with --all-to-siem: the configured transform (removing and masking
fields) is applied and the lines go to every destination that receives the filtered stream.
Archive copies are never changed.
"""
import calendar
import copy
import glob
import gzip
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import zlib

from . import gate
from .core import FilterError

MAX_HOURS = 31 * 24
EXAMPLES = 50
_NAME = re.compile(r"archive-(\d{4})(\d{2})(\d{2})-(\d{2})\.log\.gz$")


def hour_of(path):
    m = _NAME.search(os.path.basename(path))
    if not m:
        return None
    y, mo, d, h = map(int, m.groups())
    return calendar.timegm((y, mo, d, h, 0, 0))


_HEAD = b"\x1f\x8b\x08\0\0\0\0\0"         # how each block that the gateway writes begins
_HOLD = 16 << 20                          # its blocks hold 4 MB; larger ones are from another program


def read_archive(path, damaged=None):
    """The text of an archive file, piece by piece. A block that was cut off (the gateway lost power, or is
    writing right now) gives its whole lines, and reading goes on with the next block. damaged is
    called with a short text for each such place."""
    with open(path, "rb") as src:
        raw = b""
        while True:
            raw = raw or src.read(1 << 20)
            if not raw:
                return
            d, pos, held, size, streamed = zlib.decompressobj(31), 0, [], 0, False
            try:
                while not d.eof:
                    if pos == len(raw):
                        more = src.read(1 << 20)
                        if not more:
                            raise zlib.error("cut off")
                        raw, pos = (more, 0) if streamed else (raw + more, pos)
                    piece = d.decompress(raw[pos:])
                    pos = len(raw)
                    if streamed:
                        yield piece
                        continue
                    held.append(piece)
                    size += len(piece)
                    if size > _HOLD:
                        streamed = True
                        yield b"".join(held)
                if not streamed:
                    yield b"".join(held)
                raw = d.unused_data
                if raw and not raw.strip(b"\0"):       # zeros at the end: a disk block never written
                    raw = b""
            except zlib.error as e:
                if streamed:
                    raise FilterError(f"{os.path.basename(path)} is damaged: {e}")
                nxt = raw.find(_HEAD, 1)
                while nxt < 0:
                    more = src.read(1 << 20)
                    if not more:
                        break
                    seen = max(1, len(raw) - len(_HEAD))
                    raw += more
                    nxt = raw.find(_HEAD, seen)
                part = _whole_lines(raw if nxt < 0 else raw[:nxt])
                if damaged:
                    damaged("end" if nxt < 0 else "middle")
                if part:
                    yield part
                if nxt < 0:
                    return
                raw = raw[nxt:]


def _whole_lines(block):
    d, out = zlib.decompressobj(31), b""
    try:
        for i in range(0, len(block), 512):
            out += d.decompress(block[i:i + 512])
    except zlib.error:
        pass
    return out[:out.rfind(b"\n") + 1]


def files_in_range(archive_dir, start, end):
    """Hourly files whose hour overlaps [start, end) (epoch seconds), oldest first."""
    out = []
    for f in glob.glob(os.path.join(archive_dir, "archive-*.log.gz")):
        h = hour_of(f)
        if h is not None and h + 3600 > start and h < end:
            out.append((h, f))
    return [f for _, f in sorted(out)]


def check_range(start, end):
    if end <= start:
        raise FilterError("the end of the time range must be after its start")
    if end - start > MAX_HOURS * 3600:
        raise FilterError(f"search at most {MAX_HOURS // 24} days at a time")


class Job:
    def __init__(self, jid, kind, user, params):
        self.id, self.kind, self.user, self.params = jid, kind, user, params
        self.state = "running"          # running | done | failed
        self.error = ""
        self.created = time.time()
        self.finished = None
        self.progress = {"files_done": 0, "files": 0, "scanned_bytes": 0, "matches": 0}
        self.examples = []
        self.export = None
        self.result = {}

    def public(self):
        return {"id": self.id, "kind": self.kind, "user": self.user, "params": self.params,
                "state": self.state, "error": self.error, "created": self.created,
                "finished": self.finished, "progress": self.progress, "examples": self.examples,
                "has_export": bool(self.export and os.path.exists(self.export)), "result": self.result}


class Archive:
    """Background search and re-send jobs for one gateway config."""

    def __init__(self, config_path, data_dir):
        self.config_path = config_path
        self.dir = os.path.join(data_dir, "exports")
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.jobs = {}
        self.lock = threading.Lock()
        self.next_id = 1

    def _new(self, kind, user, params):
        with self.lock:
            if sum(j.state == "running" for j in self.jobs.values()) >= 2:
                raise FilterError("two archive jobs are already running; wait for one to finish")
            j = Job(self.next_id, kind, user, params)
            self.jobs[j.id] = j
            self.next_id += 1
            for old in sorted(self.jobs.values(), key=lambda x: x.id)[:-20]:   # keep the last 20
                if old.state != "running":
                    if old.export and os.path.exists(old.export):
                        os.remove(old.export)
                    del self.jobs[old.id]
            return j

    def job(self, jid):
        return self.jobs.get(jid)

    def list(self):
        return [j.public() for j in sorted(self.jobs.values(), key=lambda x: -x.id)]

    # ------------------------------------------------------------------ search
    def search(self, user, start, end, condition, wait=False):
        cfg, fmt, _, _ = gate.load_config(self.config_path)
        arch = cfg.get("archive", {}).get("dir")
        if not arch:
            raise FilterError("archive.dir is not set: there is no archive to search")
        check_range(start, end)
        condition = (condition or "").strip()
        filt = gate.make_filter(cfg, fmt, condition) if condition else None    # syntax errors now
        files = files_in_range(arch, start, end)
        from .archive_copy import settings
        other = settings(cfg)                         # two gateways: the other one's files too
        if other:
            both = [(hour_of(f), i, f) for i, d in enumerate((arch, other["dir"])) for f in files_in_range(d, start, end)]
            files = [f for _, _, f in sorted(both)]
        j = self._new("search", user, {"start": start, "end": end, "condition": condition,
                                       **({"other": other["host"]} if other else {})})
        j.progress["files"] = len(files)
        j.export = os.path.join(self.dir, f"search-{j.id}.log.gz")
        t = threading.Thread(target=self._run_search, args=(j, filt, files), daemon=True)
        t.start()
        if wait:
            t.join()
        return j

    def _run_search(self, j, filt, files):
        try:
            with gzip.open(j.export, "wb", compresslevel=6) as out:
                for f in files:
                    self._search_file(j, filt, f, out)
                    j.progress["files_done"] += 1
            j.state = "done"
        except Exception as e:                       # noqa: BLE001 - reported to the user
            j.state, j.error = "failed", str(e)
        j.finished = time.time()

    def _search_file(self, j, filt, path, out):
        def take(chunk):
            for line in chunk.splitlines(keepends=True):
                if len(j.examples) < EXAMPLES:
                    j.examples.append(line.rstrip(b"\n").decode("utf-8", "replace")[:2000])
                j.progress["matches"] += 1
            out.write(chunk)

        def damaged(where):
            if where == "middle" or hour_of(path) + 3600 < time.time():     # else: being written right now
                n = os.path.basename(path)
                if n not in j.result.setdefault("cut_off", []):
                    j.result["cut_off"].append(n)

        src = read_archive(path, damaged)
        if filt is None:
            tail = b""
            for b in src:
                j.progress["scanned_bytes"] += len(b)
                b = tail + b
                cut = b.rfind(b"\n") + 1
                tail = b[cut:]
                take(b[:cut])
            if tail:
                take(tail + b"\n")
            return
        p = subprocess.Popen([filt.binary(), "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        err = []

        def feed():
            try:
                for b in src:
                    j.progress["scanned_bytes"] += len(b)
                    p.stdin.write(b)
            except (OSError, FilterError) as e:
                err.append(e)
            finally:
                try:
                    p.stdin.close()
                except OSError:
                    pass
        t = threading.Thread(target=feed, daemon=True)
        t.start()
        tail = b""
        while True:
            b = p.stdout.read(1 << 16)
            if not b:
                break
            b = tail + b
            cut = b.rfind(b"\n") + 1
            tail = b[cut:]
            if cut:
                take(b[:cut])
        if tail:
            take(tail + b"\n")
        t.join()
        if p.wait() != 0:
            raise FilterError(f"the filter failed on {os.path.basename(path)}")
        if err:
            raise FilterError(f"reading {os.path.basename(path)}: {err[0]}")

    # ------------------------------------------------------------------ re-send
    def resend(self, user, search_id, wait=False, cc=None):
        s = self.job(search_id)
        if not s or s.kind != "search" or s.state != "done" or not s.export or not os.path.exists(s.export):
            raise FilterError("re-send the results of a finished search")
        cfg, _, _, _ = gate.load_config(self.config_path)
        rcfg = resend_config(cfg)
        if not gate.siem_outputs(rcfg):
            raise FilterError("no destination receives the filtered stream; nothing to re-send to")
        exe, _ = gate.build(self.config_path, None, cc)
        j = self._new("resend", user, {"search": search_id, "matches": s.progress["matches"],
                                       "destinations": [o["url"] for o in gate.siem_outputs(rcfg)]})
        t = threading.Thread(target=self._run_resend, args=(j, exe, rcfg, s.export), daemon=True)
        t.start()
        if wait:
            t.join()
        return j

    def _run_resend(self, j, exe, rcfg, export):
        tmp = tempfile.mkdtemp(prefix="sf-resend-")
        try:
            stats = os.path.join(tmp, "stats.json")
            rcfg = copy.deepcopy(rcfg)
            rcfg["stats"] = {"file": stats, "interval": 5}
            args = [a for a in gate._strip_listeners(gate.run_args(rcfg))]
            args += ["--in", "-", "--all-to-siem"]
            p = subprocess.Popen([exe] + args, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
            with gzip.open(export, "rb") as src:
                try:
                    shutil.copyfileobj(src, p.stdin, 1 << 20)
                finally:
                    p.stdin.close()
            errtext = p.stderr.read().decode("utf-8", "replace")
            rc = p.wait()
            st = {}
            if os.path.exists(stats):
                with open(stats) as fh:
                    st = json.load(fh)
            outs = st.get("outputs") or []
            j.result = {"sent": st.get("siem_msgs", 0),
                        "destinations": [{k: d.get(k) for k in ("url", "msgs", "delivered", "lost", "rejected")}
                                         for d in outs]}
            lost = sum((d.get("lost") or 0) + (d.get("rejected") or 0) for d in outs)
            if rc != 0:
                j.state, j.error = "failed", errtext.strip()[-500:] or f"exit code {rc}"
            elif lost:
                j.state, j.error = "failed", f"{lost:,} messages could not be delivered; see the destinations"
            else:
                j.state = "done"
            j.progress["matches"] = st.get("in_msgs", 0)
        except Exception as e:                       # noqa: BLE001
            j.state, j.error = "failed", str(e)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
            j.finished = time.time()


def resend_config(cfg):
    """The config for re-sending: no listeners, no archive, only destinations of the filtered stream."""
    r = copy.deepcopy(cfg)
    r.pop("archive", None)
    r.pop("stats", None)
    r.pop("sources", None)
    r.pop("ha", None)
    r["input"] = {k: v for k, v in r.get("input", {}).items() if k in ("format", "columns", "delimiter")}
    siem = r.get("siem")
    if isinstance(siem, dict) and siem.get("what", "filtered") != "filtered":
        r.pop("siem")
    outs = [o for o in (r.get("outputs") or []) if isinstance(o, dict) and o.get("what", "filtered") == "filtered"]
    if outs:
        r["outputs"] = outs
    else:
        r.pop("outputs", None)
    return r
