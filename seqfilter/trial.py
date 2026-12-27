"""Trial mode: measure what the gateway would save, without being in the path to the SIEM.

    seqfilter-gate trial gate.toml                  # live: listen for a copy of the logs
    seqfilter-gate trial gate.toml --in fw.log ...  # offline: read exported log files
    seqfilter-gate trial-report trial-dir/          # the report (also written on stop)

The trial runs the bank's own rules on a *copy* of its logs. It sends nothing anywhere: no SIEM,
no other destination, no archive unless [trial] archive = true. It keeps:

* the gateway's exact counters, once a minute, in timeline.jsonl (messages and bytes in, what
  would go to the SIEM, what would stay out);
* a small random sample (one message in sample_every, default 100) marked with the decision, in
  sample.log, to show which kinds of messages make up the volume, with real examples. It stays
  on the bank's server.

[trial] settings (all optional): dir, udp, tcp (ports for the copy, instead of [input]),
sample_every, sample_max_mb, group_by (fields that name a kind of message), price_per_gb,
currency, archive.
"""
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from collections import defaultdict

from . import gate, rollup
from .core import FilterError

DEFAULT_GROUP = {"kv": ["type", "subtype", "action"], "cef": ["cef.vendor", "cef.name", "act"],
                 "json": ["event.code", "event.action", "EventID"], "csv": []}


def _trial_cfg(cfg, tdir):
    t = cfg.get("trial", {}) if isinstance(cfg.get("trial"), dict) else {}
    tc = {"input": dict(cfg.get("input", {})), "rules": cfg.get("rules", {}),
          "transform": cfg.get("transform", {}),
          "stats": {"file": os.path.join(tdir, "stats.json"), "interval": 10}}
    for k in ("udp", "tcp"):
        if t.get(k):
            tc["input"][k] = t[k]
    if t.get("udp") or t.get("tcp"):          # the copy arrives on its own ports
        tc["input"].pop("tls_port", None)
    if t.get("archive"):
        tc["archive"] = {"dir": os.path.join(tdir, "archive"), "what": "all"}
    return tc, t


def _args(cfg, tdir, t):
    tc, _ = _trial_cfg(cfg, tdir)
    args = gate.run_args(tc)           # no [siem], no [[outputs]]: nothing leaves the server
    args += ["--sample-file", os.path.join(tdir, "sample.log"),
             "--sample-every", str(int(t.get("sample_every", 100))),
             "--sample-max-bytes", str(int(t.get("sample_max_mb", 200)) << 20),
             "--rule-count-every", "1"]       # a trial counts every dropped message per rule
    from . import ext
    for _, more in ext.call("trial_args", cfg, tdir):
        args += list(more or [])
    return args


def _read_stats(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


KEYS = ("in_msgs", "in_bytes", "siem_msgs", "siem_bytes", "drop_msgs", "drop_bytes", "rate_limited_msgs",
        "rolled_up_msgs", "summary_msgs")


def _record(tdir, s, run):
    with open(os.path.join(tdir, "timeline.jsonl"), "a") as fh:
        fh.write(json.dumps({"t": int(s.get("updated", time.time())), "run": run,
                             **{k: s.get(k, s.get(k.replace("drop_", "dropped_"), 0)) for k in KEYS},
                             "drop_rules": s.get("drop_rules"),
                             **{k: s.get(k) for k in _ext_keys()}}) + "\n")


def _ext_keys():
    from . import ext
    return ext.stats_keys()


def run(config, infiles=None, tdir=None, poll=60, cc=None, days=None):
    cfg, fmt, _, _ = gate.load_config(config)
    t = cfg.get("trial", {}) if isinstance(cfg.get("trial"), dict) else {}
    tdir = os.path.abspath(tdir or t.get("dir") or "seqfilter-trial")
    os.makedirs(tdir, exist_ok=True)
    meta_path = os.path.join(tdir, "trial.json")
    meta = {}
    if os.path.exists(meta_path):
        with open(meta_path) as fh:
            meta = json.load(fh)
    meta.setdefault("started", int(time.time()))
    meta.update({"config": os.path.abspath(config), "format": fmt, "rules": cfg.get("rules", {}),
                 "sample_every": int(t.get("sample_every", 100)), "group_by": t.get("group_by") or DEFAULT_GROUP.get(fmt, []),
                 "price_per_gb": t.get("price_per_gb", cfg.get("stats", {}).get("price_per_gb")),
                 "currency": t.get("currency", cfg.get("stats", {}).get("currency", ""))})
    meta["runs"] = meta.get("runs", 0) + 1
    meta["rollups"] = [r["name"] for r in rollup.load(cfg, fmt)]
    from . import ext
    meta["ext"] = {n: m for n, m in ext.call("trial_meta", cfg, fmt, os.path.abspath(config)) if m is not None}
    if infiles:
        # Files carry no reliable clock, so the period they cover must be stated
        # for any per-day or per-year figure; without it the report gives none.
        meta["offline_days"] = meta.get("offline_days", 0) + (float(days) if days else 0)
        meta["offline"] = True
    with open(meta_path, "w") as fh:
        json.dump(meta, fh, indent=2)
    exe, _ = gate.build(config, None, cc)
    args = _args(cfg, tdir, t)
    stats = os.path.join(tdir, "stats.json")
    if infiles:                                    # offline: each file in turn
        for f in infiles:
            if os.path.exists(stats):
                os.remove(stats)
            p = subprocess.run([exe] + args + ["--in", f], stderr=subprocess.PIPE)
            if p.returncode != 0:
                raise FilterError(f"{f}: {p.stderr.decode(errors='replace').strip()[-300:]}")
            s = _read_stats(stats)
            if s:
                _record(tdir, s, f"{meta['runs']}:{os.path.basename(f)}")
        return report(tdir)
    print(f"trial running: copies of the logs go to {', '.join(_listeners(cfg, t)) or 'the [input] ports'}; "
          f"nothing is sent anywhere. Results in {tdir}. Stop with Ctrl-C (or systemctl stop): "
          "the report is written then.", flush=True)
    proc = subprocess.Popen([exe] + args)
    stop = {"now": False}

    def on_signal(*_):
        stop["now"] = True
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    last = None
    try:
        while not stop["now"] and proc.poll() is None:
            for _ in range(int(poll * 10)):
                if stop["now"] or proc.poll() is not None:
                    break
                time.sleep(0.1)
            s = _read_stats(stats)
            if s and s.get("updated") != last:
                _record(tdir, s, str(meta["runs"]))
                last = s.get("updated")
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(30)
            except subprocess.TimeoutExpired:
                proc.kill()
        s = _read_stats(stats)
        if s and s.get("updated") != last:
            _record(tdir, s, str(meta["runs"]))
    return report(tdir)


def _listeners(cfg, t):
    inp = cfg.get("input", {})
    out = []
    for k in ("udp", "tcp"):
        port = t.get(k) or inp.get(k)
        if port:
            out.append(f"{k.upper()} {port}")
    return out


# ------------------------------------------------------------------ report
def _totals(tdir):
    """Sum over runs: counters restart with each gateway start, so each run counts its last value."""
    path = os.path.join(tdir, "timeline.jsonl")
    if not os.path.exists(path):
        raise FilterError(f"no measurements in {tdir} yet")
    rows = [json.loads(l) for l in open(path) if l.strip()]
    per_run, minutes = {}, []
    for r in rows:
        prev = per_run.get(r["run"])
        if prev and r["in_msgs"] >= prev["in_msgs"] and r["t"] > prev["t"]:
            minutes.append((r["t"], r["in_msgs"] - prev["in_msgs"], r["t"] - prev["t"], r))
        per_run[r["run"]] = r
    tot = {k: sum(r.get(k, 0) for r in per_run.values()) for k in KEYS}
    days = defaultdict(lambda: defaultdict(int))
    seen = {}
    for r in rows:                                 # bytes per UTC day, from the differences
        prev = seen.get(r["run"], {k: 0 for k in KEYS})
        if r["in_msgs"] < prev.get("in_msgs", 0):
            prev = {k: 0 for k in KEYS}
        d = time.strftime("%Y-%m-%d", time.gmtime(r["t"]))
        for k in KEYS:
            days[d][k] += r.get(k, 0) - prev.get(k, 0)
        seen[r["run"]] = r
    rules = {}
    for r in per_run.values():                     # each run's last counters, summed
        for x in r.get("drop_rules") or []:
            k = (x["rule"], x["label"])
            v = rules.setdefault(k, [0, 0])
            v[0] += x["msgs"]
            v[1] += x["bytes"]
    tot["drop_rules"] = [{"rule": k[0], "label": k[1], "msgs": v[0], "bytes": v[1]}
                         for k, v in sorted(rules.items(), key=lambda kv: -kv[1][1])]
    tot["_runs"] = list(per_run.values())
    peak = max((m[1] / m[2] for m in minutes if m[2] > 0), default=None)
    t0, t1 = min(r["t"] for r in rows), max(r["t"] for r in rows)
    return tot, {d: dict(v) for d, v in sorted(days.items())}, peak, t0, t1


def _pairs(fmt, line, columns=None):
    from . import ref
    b = line.encode()
    if fmt in ("kv", "cef"):
        pairs = ref.kv_pairs(b) if fmt == "kv" else ref.cef_pairs(b)
        dec = lambda x: x.decode("utf-8", "replace") if isinstance(x, (bytes, bytearray)) else x
        return {dec(k): dec(v) for k, v in reversed(pairs)}
    if fmt == "json":
        try:
            obj = json.loads(line)
        except ValueError:
            return {}
        out = {}

        def walk(p, v):
            if isinstance(v, dict):
                for k, x in v.items():
                    walk(f"{p}.{k}" if p else k, x)
            else:
                out[p] = v
        walk("", obj)
        return out
    if fmt == "csv" and columns:
        return dict(zip(columns, line.split(",")))
    return {}


def _kinds(tdir, meta):
    path = os.path.join(tdir, "sample.log")
    kinds = defaultdict(lambda: {"K": [0, 0], "D": [0, 0], "R": [0, 0], "examples": []})
    n = 0
    if not os.path.exists(path):
        return {}, 0
    group = meta.get("group_by") or []
    fmt = meta.get("format", "kv")
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            if len(raw) < 3 or raw[1] != "\t" or raw[0] not in "KDR":
                continue
            mark, msg = raw[0], raw[2:].rstrip("\n")
            n += 1
            ps = _pairs(fmt, msg)
            key = " · ".join(f"{g}={ps[g]}" for g in group if ps.get(g) not in (None, "")) or "(no grouping field)"
            k = kinds[key]
            k[mark][0] += 1
            k[mark][1] += len(msg) + 1
            if mark == "D" and len(k["examples"]) < 3:
                k["examples"].append(msg[:300])
    return kinds, n


def report(tdir):
    tdir = os.path.abspath(tdir)
    with open(os.path.join(tdir, "trial.json")) as fh:
        meta = json.load(fh)
    tot, days, peak, t0, t1 = _totals(tdir)
    kinds, nsample = _kinds(tdir, meta)
    every = meta.get("sample_every", 100)
    gb = lambda b: b / 1e9
    inb, siemb = tot["in_bytes"], tot["siem_bytes"]
    red = 1 - siemb / inb if inb else 0.0
    # The per-day and per-year figures need a period that means something:
    # the stated days for files, or at least an hour of live measurement.
    if meta.get("offline"):
        span_days = meta.get("offline_days") or None
        basis = "stated" if span_days else None
    else:
        span_days = (t1 - t0) / 86400 if t1 - t0 >= 3600 else None
        basis = "measured" if span_days else None
    price, cur = meta.get("price_per_gb"), meta.get("currency", "")
    data = {
        "period": {"from": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t0)),
                   "to": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t1)),
                   "days": round(span_days, 2) if span_days else None, "basis": basis},
        "totals": tot, "reduction_bytes": round(red, 4),
        "reduction_msgs": round(1 - tot["siem_msgs"] / tot["in_msgs"], 4) if tot["in_msgs"] else 0.0,
        "per_day": ({d: {"in_bytes": v["in_bytes"], "siem_bytes": v["siem_bytes"]} for d, v in days.items()}
                    if not meta.get("offline") else {}),
        "peak_msgs_per_s": round(peak) if peak else None,
        "avg_gb_per_day": ({"in": round(gb(inb) / span_days, 3), "siem": round(gb(siemb) / span_days, 3),
                            "avoided": round(gb(inb - siemb) / span_days, 3)} if span_days else None),
        "offline": bool(meta.get("offline")), "rules": meta.get("rules"), "rollups": meta.get("rollups") or [], "sample": {"messages": nsample, "one_in": every},
        "kinds": sorted(({"kind": k, "to_siem_msgs": v["K"][0] * every, "kept_out_msgs": v["D"][0] * every,
                          "rate_limited_msgs": v["R"][0] * every,
                          "to_siem_bytes": v["K"][1] * every, "kept_out_bytes": v["D"][1] * every,
                          "examples_kept_out": v["examples"]} for k, v in kinds.items()),
                        key=lambda x: -(x["to_siem_bytes"] + x["kept_out_bytes"]))[:40],
    }
    runs = tot.pop("_runs", [])
    from . import ext
    ext_md = []
    for n, m in ext.all_extensions():
        if hasattr(m, "trial_report"):
            xd, lines = m.trial_report(tdir, (meta.get("ext") or {}).get(n), runs)
            if xd is not None:
                data.setdefault("ext", {})[n] = xd
            ext_md += lines or []
    if price and span_days:
        data["estimate"] = {"price_per_gb": price, "currency": cur,
                            "avoided_per_year": round(gb(inb - siemb) / span_days * 365 * float(price))}
    body = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    data["fingerprint"] = hashlib.sha256(body).hexdigest()
    with open(os.path.join(tdir, "report.json"), "w") as fh:
        json.dump(data, fh, indent=2)
    md = _markdown(data, ext_md)
    with open(os.path.join(tdir, "report.md"), "w") as fh:
        fh.write(md)
    return md


def _size(b):
    for unit, n in (("GB", 1e9), ("MB", 1e6), ("KB", 1e3)):
        if b >= n:
            return f"{b / n:,.2f} {unit}"
    return f"{b:,} bytes"


def _markdown(d, ext_md=()):
    pct = lambda x: f"{100 * x:.1f}%"
    t = d["totals"]
    p = d["period"]
    if p["basis"] == "stated":
        period = f"Files covering {p['days']:g} day{'' if p['days'] == 1 else 's'} (as stated), read {p['to']}."
    elif p["basis"] == "measured":
        period = f"Period: {p['from']} to {p['to']} ({p['days']} days)."
    else:
        period = f"Period: {p['from']} to {p['to']}."
    out = ["# seqfilter trial report", "", f"{period} Fingerprint: `{d['fingerprint'][:16]}`.", "",
           "Measured on a copy of the logs with the rules below. Nothing was sent anywhere.", "",
           "## Result", "",
           "| | Messages | Volume |", "| --- | --- | --- |",
           f"| In | {t['in_msgs']:,} | {_size(t['in_bytes'])} |",
           f"| Would go to the SIEM | {t['siem_msgs']:,} | {_size(t['siem_bytes'])} |",
           f"| Would be kept out | {t['in_msgs'] - t['siem_msgs']:,} | {_size(t['in_bytes'] - t['siem_bytes'])} |"]
    if t.get("rate_limited_msgs"):
        out.append(f"| of which over a rate limit | {t['rate_limited_msgs']:,} | |")
    if t.get("rolled_up_msgs"):
        out.append(f"| of which rolled up (summaries sent: {t['summary_msgs']:,}) | {t['rolled_up_msgs']:,} | |")
    if d.get("offline") and d.get("rollups"):
        out += ["", "The roll-ups are not included: files do not say when a message arrived. "
                    "The volume to the SIEM would be lower with them."]
    out += ["", f"**Volume kept out of the SIEM: {pct(d['reduction_bytes'])}** "
                f"({pct(d['reduction_msgs'])} of messages)."]
    a = d.get("avg_gb_per_day")
    if a:
        g = lambda x: _size(int(x * 1e9))
        out += ["", f"Average per day: {g(a['in'])} in, {g(a['siem'])} to the SIEM, {g(a['avoided'])} avoided."
                + (f" Peak: {d['peak_msgs_per_s']:,} messages/s (one-minute average)." if d.get("peak_msgs_per_s") else "")]
    else:
        out += ["", "No per-day or per-year figures: " + (
            "say how many days the files cover with --days." if p["basis"] is None and d.get("offline")
            else "the trial ran for less than an hour.")]
    if d.get("estimate"):
        e = d["estimate"]
        out += ["", f"At {e['price_per_gb']} {e['currency']} per GB indexed, the volume avoided is worth about "
                    f"**{e['avoided_per_year']:,} {e['currency']} a year**. This is an estimate: what the bank "
                    "actually saves depends on its SIEM contract (licence tiers, commitments, renewal dates), "
                    "minus the cost of keeping the archive."]
    if len(d["per_day"]) > 1:
        out += ["", "## Per day", "", "| Day (UTC) | In | To the SIEM | Kept out |", "| --- | --- | --- | --- |"]
        for day, v in d["per_day"].items():
            r = 1 - v["siem_bytes"] / v["in_bytes"] if v["in_bytes"] else 0
            out.append(f"| {day} | {_size(v['in_bytes'])} | {_size(v['siem_bytes'])} | {pct(r)} |")
    dr = t.get("drop_rules") or []
    if dr:
        kept = sum(x["bytes"] for x in dr) or 1
        out += ["", "## What each drop rule keeps out", "",
                "Counted for every message (a message matching several rules counts for the first one).", "",
                "| Rule | Matches | Kept out | Messages | Share |", "| --- | --- | --- | --- | --- |"]
        for x in dr:
            out.append(f"| {'#' + str(x['rule']) if x['rule'] else ''} | `{x['label']}` | {_size(x['bytes'])} | "
                       f"{x['msgs']:,} | {pct(x['bytes'] / kept)} |")
    out += list(ext_md)
    s = d["sample"]
    if d["kinds"]:
        out += ["", "## What makes up the volume", "",
                f"Estimated from a random sample of {s['messages']:,} messages (one in {s['one_in']}); "
                "small kinds are less precise.", "",
                "| Kind of message | To the SIEM | Kept out | Share kept out |", "| --- | --- | --- | --- |"]
        for k in d["kinds"][:25]:
            tot = k["to_siem_bytes"] + k["kept_out_bytes"]
            out.append(f"| {k['kind']} | {_size(k['to_siem_bytes'])} | {_size(k['kept_out_bytes'])} | "
                       f"{pct(k['kept_out_bytes'] / tot) if tot else '-'} |")
        ex = [k for k in d["kinds"] if k["examples_kept_out"]][:10]
        if ex:
            out += ["", "## Examples of what would be kept out", "",
                    "For the security team: check that nothing a detection relies on is in these kinds. "
                    "These are real messages; keep this report inside the bank.", ""]
            for k in ex:
                out += [f"**{k['kind']}**", ""] + [f"    {e}" for e in k["examples_kept_out"]] + [""]
    r = d.get("rules") or {}
    out += ["## Rules used", "", "Keep always:", "", "```", (r.get("keep_always") or "(none)").strip(), "```", "",
            "Drop:", "", "```", (r.get("drop") or "").strip(), "```", "",
            "## What this report does not show", "",
            "* Whether the SIEM's detections still work on the reduced stream: run the bank's use cases "
            "against it during the pilot.",
            "* Messages lost before they reached the trial (for example UDP syslog dropped in the network).",
            "* The bank's actual saving: that depends on its SIEM contract.", ""]
    return "\n".join(out)
