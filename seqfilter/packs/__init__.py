"""Ready rule packs for common log sources.

Each pack is a TOML file in this folder: [pack] (title, format, notes), [rules] (keep_always, drop)
and [[sample]] lines with the routing they must get (siem = true/false). The samples are checked
by the test suite with both the compiled C filter and the Python reference.
"""
from importlib import resources

from ..core import FilterError


def _toml():
    try:
        import tomllib
    except ImportError:                      # Python < 3.11
        import tomli as tomllib
    return tomllib


def names():
    return sorted(p.name[:-5] for p in resources.files(__package__).iterdir() if p.name.endswith(".toml"))


def load(name):
    if name not in names():
        raise FilterError(f"no rule pack named {name!r}; available: {', '.join(names())}")
    text = resources.files(__package__).joinpath(name + ".toml").read_text()
    d = _toml().loads(text)
    p = d["pack"]
    return {"name": name, "title": p["title"], "format": p["format"], "notes": p.get("notes", ""),
            "keep_always": d["rules"].get("keep_always", "").strip(), "drop": d["rules"]["drop"].strip(),
            "text": d.get("text", {}).get("patterns", []),
            "samples": [(s["line"], bool(s["siem"])) for s in d.get("sample", [])]}


def all_packs():
    return [load(n) for n in names()]


def listing():
    out = []
    for p in all_packs():
        out.append(f"{p['name']:<20} {p['title']}  [format {p['format']}]")
    out.append("\nstart from one:  seqfilter-gate init --pack NAME gate.toml")
    return "\n".join(out)


def _q(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def config_text(name):
    """A complete, commented starting config for this pack."""
    p = load(name)
    for rule in (p["keep_always"], p["drop"]):
        if "'''" in rule:
            raise FilterError("a rule cannot contain three single quotes in a row")
    return f"""# seqfilter-gate configuration, started from the rule pack "{name}":
#   {p['title']}
# {p['notes']}
#
# 1. Set [siem] to your SIEM and [input] allow to your devices' addresses.
# 2. Check a sample:     seqfilter-gate check gate.toml sample.log
# 3. Self-check:         seqfilter-gate doctor gate.toml

[input]
format = {_q(p['format'])}
udp = 514
tcp = 514
# allow = ["10.20.0.0/16"]               # only these senders (recommended)

[rules]
keep_always = '''
{p['keep_always']}
'''
drop = '''
{p['drop']}
'''

[siem]
# Until you set your SIEM, messages for it are written to this file.
type = "syslog"
url = "file:/var/lib/seqfilter/siem-test.log"

[archive]
dir = "/var/lib/seqfilter/archive"
what = "all"
level = 1

[stats]
file = "/run/seqfilter/stats.json"
interval = 10
"""
