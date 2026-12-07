"""Generate realistic FortiGate-style syslog lines (key=value) for tests and benchmarks.

The mix follows a typical enterprise firewall: mostly allowed/closed traffic sessions,
some denies, UTM events (IPS, antivirus, web filter, application control) and system
events (admin logins, config changes).

    python fortigate_logs.py 1000000 > fortigate.log
"""
import random
import sys

SERVICES = [("DNS", 17, 53), ("HTTPS", 6, 443), ("HTTP", 6, 80), ("NTP", 17, 123),
            ("SMB", 6, 445), ("RDP", 6, 3389), ("SSH", 6, 22), ("LDAP", 6, 389)]
APPS = ["Microsoft.Office.365", "Google.Services", "SSL", "DNS", "Zoom", "Windows.Update"]
COUNTRIES = ["Reserved", "Serbia", "Germany", "United States", "Netherlands", "China", "Russian Federation"]
ATTACKS = ["MS.SMB.Server.SMB1.Trans2.Secondary.Handling.Code.Execution", "SQL.Injection",
           "Apache.Log4j.Error.Log.Remote.Code.Execution", "Nmap.Script.Scanner"]


def ip(rng, internal):
    return f"10.{rng.randint(0, 40)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}" if internal else \
        f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def line(rng, t):
    hh, mm, ss = (t // 3600) % 24, (t // 60) % 60, t % 60
    common = (f'date=2026-12-07 time={hh:02d}:{mm:02d}:{ss:02d} devname="FGT-HQ-01" devid="FG100FTK19000123" '
              f'eventtime=17963{t:08d}000000 tz="+0100"')
    r = rng.random()
    if r < 0.88:                                   # traffic
        svc, proto, port = rng.choice(SERVICES)
        action = rng.choices(["accept", "close", "timeout", "deny", "server-rst", "client-rst"],
                             [40, 40, 6, 6, 4, 4])[0]
        level = "warning" if action == "deny" else "notice"
        pri = 188 if action == "deny" else 189
        out = rng.random() < 0.7
        return (f"<{pri}>{common} logid=\"00000000{'13' if action != 'deny' else '11'}\" type=\"traffic\" "
                f'subtype="forward" level="{level}" vd="root" srcip={ip(rng, True)} srcport={rng.randint(1024, 65535)} '
                f'srcintf="port1" srcintfrole="lan" dstip={ip(rng, not out)} dstport={port} dstintf="wan1" '
                f'dstintfrole="wan" srccountry="Reserved" dstcountry="{rng.choice(COUNTRIES)}" '
                f'sessionid={rng.randint(10**6, 10**9)} proto={proto} action="{action}" policyid={rng.randint(1, 60)} '
                f'policytype="policy" service="{svc}" trandisp="snat" duration={rng.randint(0, 600)} '
                f'sentbyte={rng.randint(40, 2_000_000)} rcvdbyte={rng.randint(0, 9_000_000)} '
                f'sentpkt={rng.randint(1, 900)} rcvdpkt={rng.randint(0, 900)} appcat="unscanned"')
    if r < 0.97:                                   # UTM
        sub = rng.choices(["ips", "virus", "webfilter", "app-ctrl", "dns"], [15, 3, 30, 40, 12])[0]
        if sub == "ips":
            return (f'<185>{common} logid="0419016384" type="utm" subtype="ips" eventtype="signature" '
                    f'level="alert" vd="root" severity="{rng.choice(["medium", "high", "critical"])}" '
                    f'srcip={ip(rng, False)} dstip={ip(rng, True)} action="{rng.choice(["dropped", "detected", "reset"])}" '
                    f'attack="{rng.choice(ATTACKS)}" attackid={rng.randint(10000, 60000)} msg="ips: attack detected"')
        if sub == "virus":
            return (f'<185>{common} logid="0211008192" type="utm" subtype="virus" eventtype="infected" '
                    f'level="warning" vd="root" action="blocked" virus="EICAR_TEST_FILE" '
                    f'url="http://files.example.net/dl/{rng.randint(1, 999)}.zip" srcip={ip(rng, False)} dstip={ip(rng, True)}')
        action = rng.choices(["passthrough", "blocked", "pass"], [80, 10, 10])[0]
        return (f'<190>{common} logid="0316013056" type="utm" subtype="{sub}" eventtype="ftgd_allow" '
                f'level="{"warning" if action == "blocked" else "notice"}" vd="root" srcip={ip(rng, True)} '
                f'dstip={ip(rng, False)} action="{action}" hostname="www.{rng.choice(["example", "cdn", "news", "bank"])}.com" '
                f'catdesc="{rng.choice(["Business", "Information Technology", "Search Engines and Portals"])}" '
                f'app="{rng.choice(APPS)}"')
    sub = rng.choice(["system", "user", "vpn"])           # events
    action = rng.choice(["login", "logout", "edit", "tunnel-up", "tunnel-down"])
    status = rng.choices(["success", "failed"], [85, 15])[0]
    lvl = "alert" if status == "failed" and action == "login" else "information"
    return (f'<{185 if lvl == "alert" else 190}>{common} logid="0100032001" type="event" subtype="{sub}" '
            f'level="{lvl}" vd="root" logdesc="Admin {action}" user="{rng.choice(["admin", "netops", "audit"])}" '
            f'ui="https({ip(rng, True)})" action="{action}" status="{status}" msg="Administrator {action} {status}"')


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 100000
    rng = random.Random(42)
    out = sys.stdout
    for i in range(n):
        out.write(line(rng, i // 50) + "\n")


if __name__ == "__main__":
    main()
