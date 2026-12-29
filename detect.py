from collections import defaultdict
from datetime import timedelta
from config import RULES

FAILS = ("fail", "invalid_user")

def _sev(score):
    return "Critical" if score >= 80 else "High" if score >= 60 else "Medium" if score >= 35 else "Low"

def _windows(items, window):
    """Yield the densest sliding window of (ts, ...) tuples sorted by ts."""
    best, j = [], 0
    for i in range(len(items)):
        while items[i][0] - items[j][0] > timedelta(seconds=window): j += 1
        if i - j + 1 > len(best): best = items[j:i + 1]
    return best

def detect(events):
    alerts, events = [], sorted(events, key=lambda e: e["ts"])
    fails = [e for e in events if e["event"] in FAILS]
    by_ip, by_user = defaultdict(list), defaultdict(list)
    for e in fails:
        by_ip[e["ip"]].append(e)
        if e["user"]: by_user[e["user"]].append(e)

    def add(rule, sev_score, ip, user, evs, detail):
        srcs = sorted({e["source"] for e in evs})
        alerts.append({"rule": rule, "severity": _sev(sev_score), "score": min(sev_score, 100), "ip": ip, "ips": sorted({e["ip"] for e in evs}),
                       "user": user, "count": len(evs), "sources": ",".join(srcs),
                       "first": min(e["ts"] for e in evs).isoformat(), "last": max(e["ts"] for e in evs).isoformat(),
                       "detail": detail})

    for ip, evs in by_ip.items():
        r = RULES["brute_force"]
        for src in {e["source"] for e in evs}:
            w = _windows([(e["ts"], e) for e in evs if e["source"] == src], r["window_sec"])
            nu = len({e["user"] for _, e in w if e["user"]})
            if len(w) >= r["threshold"] and not (nu >= RULES["spraying"]["min_users"] and len(w) / nu < 4):
                key = lambda u: sum(1 for _, e in w if (e["user"] or "(web form)") == u)
                top = max({e["user"] or "(web form)" for _, e in w}, key=key)
                add("Brute force", 30 + len(w) * 4, ip, top, [e for _, e in w], f"{len(w)} failed logins in {r['window_sec']}s via {src}")
        r = RULES["spraying"]
        w = _windows([(e["ts"], e) for e in evs if e["user"]], r["window_sec"])
        users = {e["user"] for _, e in w}
        if len(users) >= r["min_users"] and len(w) / len(users) < 4:  # few tries per account = spraying
            add("Password spraying", 45 + len(users) * 6, ip, f"{len(users)} accounts", [e for _, e in w],
                f"~{len(w)/len(users):.1f} attempts per account across {len(users)} accounts")
        r = RULES["enumeration"]
        inv = [(e["ts"], e) for e in evs if e["event"] == "invalid_user"]
        w = _windows(inv, r["window_sec"])
        if len({e["user"] for _, e in w}) >= r["min_users"]:
            add("Account enumeration", 40 + len(w) * 3, ip, "multiple invalid", [e for _, e in w], "Probing non-existent usernames")

    r = RULES["web_scan"]
    probes = defaultdict(list)
    for e in events:
        if e["event"] == "web_probe": probes[e["ip"]].append((e["ts"], e))
    for ip, pl in probes.items():
        w = _windows(pl, r["window_sec"])
        if len(w) >= r["threshold"]:
            add("Web scanning", 30 + len(w), ip, "-", [e for _, e in w], f"{len(w)} 401/403/404 responses")

    r = RULES["distributed"]
    for user, evs in by_user.items():
        w = _windows([(e["ts"], e) for e in evs], r["window_sec"])
        ips = {e["ip"] for _, e in w}
        if len(ips) >= r["min_ips"]:
            add("Distributed brute force", 55 + len(ips) * 5, ", ".join(sorted(ips)[:3]) + "...", user,
                [e for _, e in w], f"{len(w)} failures from {len(ips)} IPs")

    # success after many failures = possible compromise
    for ip, evs in by_ip.items():
        for sx in [e for e in events if e["ip"] == ip and e["event"] == "success"][:1]:
            before = [e for e in evs if e["ts"] <= sx["ts"]]
            if len(before) >= 5:
                add("Possible compromise", 90, ip, sx["user"], before[-3:] + [sx], "Successful login after repeated failures")
    # off-hours logins
    o = RULES["off_hours"]
    for e in events:
        if e["event"] == "success" and o["start"] <= e["ts"].hour < o["end"]:
            add("Off-hours login", 25, e["ip"], e["user"], [e], f"Successful login at {e['ts'].strftime('%H:%M')}")

    # cross-source correlation
    srcs = defaultdict(set)
    for a in alerts:
        if a["rule"] != "Off-hours login": srcs[a["ip"]].update(a["sources"].split(","))
    for ip, s in srcs.items():
        if len(s) >= 2 and not ip.endswith("..."):
            alerts.append({"rule": "Cross-source correlation", "severity": "Critical", "score": 95, "ip": ip, "ips": [ip],
                           "user": "-", "count": 0, "sources": ",".join(sorted(s)),
                           "first": "", "last": "", "detail": f"Same IP attacking {len(s)} log sources"})
    return sorted(alerts, key=lambda a: -a["score"])
