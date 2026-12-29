import sqlite3, threading, time, glob, os, json, hashlib, ipaddress, copy
from collections import Counter
from flask import Flask, jsonify, render_template, send_file, request
from werkzeug.utils import secure_filename
from config import LOG_FILES, POLL_SECONDS, DB, ALERTING, RULES
from parsers import parse_file, detect_source, PARSERS
from detect import detect
from report import build_pdf
import notifier

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
os.makedirs("uploads", exist_ok=True); os.makedirs("reports", exist_ok=True)
STATE = {"alerts": [], "events": 0, "evlist": [], "timeline": [], "updated": ""}
LOCK = threading.Lock()

# ---- editable rules (saved to rules.json, applied in place so detect.py sees them) ----
DEFAULT_RULES = copy.deepcopy(RULES)
LIMITS = {"window_sec": (5, 86400), "start": (0, 23), "end": (0, 24)}
def _apply_rules(new):
    for g, params in new.items():
        if g in RULES and isinstance(params, dict):
            for k, v in params.items():
                if k in RULES[g]:
                    lo, hi = LIMITS.get(k, (1, 100000))
                    RULES[g][k] = max(lo, min(hi, int(v)))
if os.path.exists("rules.json"):
    try: _apply_rules(json.load(open("rules.json")))
    except Exception as ex: print("rules.json ignored:", ex)

def db_exec(sql, args=()):
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS alert_status(key TEXT PRIMARY KEY, status TEXT, note TEXT, updated TEXT)")
    rows = c.execute(sql, args).fetchall(); c.commit(); c.close(); return rows

PRIV = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16")]

def sources():
    items = list(LOG_FILES.items())
    for p in sorted(glob.glob("uploads/*__*")):
        items.append((os.path.basename(p).split("__")[0], p))
    return items

def analyse():
    events = [e for src, p in sources() for e in parse_file(src, p)]
    alerts = detect(events)
    st = {k: (s, n) for k, s, n in db_exec("SELECT key,status,note FROM alert_status")}
    for al in alerts:
        al["key"] = hashlib.sha1(f"{al['rule']}|{al['ip']}|{al['user']}".encode()).hexdigest()[:10]
        al["status"], al["note"] = st.get(al["key"], ("New", ""))
    tl = Counter(e["ts"].strftime("%H:%M") for e in events if e["event"] in ("fail", "invalid_user", "web_probe"))
    with LOCK:
        STATE.update(alerts=alerts, events=len(events), evlist=events, timeline=sorted(tl.items()), updated=time.strftime("%H:%M:%S"))
    db = sqlite3.connect(DB)
    db.execute("CREATE TABLE IF NOT EXISTS alerts(rule,severity,score,ip,user,count,sources,first,last,detail)")
    db.execute("DELETE FROM alerts")
    db.executemany("INSERT INTO alerts VALUES(:rule,:severity,:score,:ip,:user,:count,:sources,:first,:last,:detail)", alerts)
    db.commit(); db.close()
    notifier.process(alerts)

def monitor():
    while True:
        try: analyse()
        except Exception as ex: print("analysis error:", ex)
        time.sleep(POLL_SECONDS)

def stats():
    with LOCK:
        op = [a for a in STATE["alerts"] if a["status"] != "Resolved"]
        sev = Counter(a["severity"] for a in op)
        return {"events": STATE["events"], "sev": dict(sev), "rules": dict(Counter(a["rule"] for a in op)),
                "timeline": STATE["timeline"], "updated": STATE["updated"]}

def uploads():
    return [{"name": os.path.basename(p).split("__", 1)[1], "source": os.path.basename(p).split("__")[0],
             "file": os.path.basename(p), "events": len(parse_file(os.path.basename(p).split("__")[0], p))}
            for p in sorted(glob.glob("uploads/*__*"))]

@app.route("/")
def index(): return render_template("index.html")

@app.route("/api/data")
def data():
    with LOCK: a = list(STATE["alerts"])
    return jsonify(alerts=a, stats=stats(), uploads=uploads(), notices=notifier.NOTICES[-6:][::-1],
                   channels=notifier.channels(), min_severity=ALERTING["min_severity"])

@app.route("/api/upload", methods=["POST"])
def upload():
    forced, out = request.form.get("source", "auto"), []
    for f in request.files.getlist("file"):
        name = secure_filename(f.filename) or "upload.log"
        tmp = os.path.join("uploads", "tmp_" + name); f.save(tmp)
        src = forced if forced in PARSERS else detect_source(tmp)
        n = len(parse_file(src, tmp)) if src else 0
        if n == 0:
            os.remove(tmp); out.append({"name": name, "ok": False, "msg": "No recognisable log lines. Pick the log type manually."})
        else:
            os.replace(tmp, os.path.join("uploads", f"{src}__{name}"))
            out.append({"name": name, "ok": True, "source": src, "events": n})
    analyse()
    return jsonify(out)

@app.route("/api/uploads/<fname>", methods=["DELETE"])
def del_upload(fname):
    p = os.path.join("uploads", secure_filename(fname))
    if os.path.exists(p): os.remove(p)
    analyse(); return jsonify(ok=True)

@app.route("/api/test-alert", methods=["POST"])
def test_alert():
    return jsonify(notifier.send_all("AuthRadar test alert", "If you can read this, notifications are working."))

@app.route("/api/rules", methods=["GET", "POST"])
def rules_api():
    if request.method == "POST":
        try:
            body = request.get_json(force=True)
            _apply_rules(DEFAULT_RULES if body.get("reset") else body)
            json.dump(RULES, open("rules.json", "w"))
        except (ValueError, TypeError, AttributeError):
            return jsonify(error="Invalid value"), 400
        analyse()
    return jsonify(rules=RULES)

@app.route("/api/alerts/status", methods=["POST"])
def set_status():
    b = request.get_json(force=True); s = b.get("status")
    if s not in ("New", "Investigating", "Resolved"): return jsonify(error="bad status"), 400
    db_exec("INSERT INTO alert_status VALUES(?,?,?,?) ON CONFLICT(key) DO UPDATE SET status=excluded.status,"
            "note=excluded.note,updated=excluded.updated", (str(b.get("key"))[:20], s, str(b.get("note", ""))[:300], time.strftime("%Y-%m-%d %H:%M:%S")))
    analyse(); return jsonify(ok=True)

@app.route("/api/blocklist")
def blocklist():
    fmt = request.args.get("fmt", "iptables"); floor = notifier.RANK.get(request.args.get("min", "High"), 2)
    ips, skipped = set(), set()
    with LOCK: al = list(STATE["alerts"])
    for a in al:
        if a["status"] == "Resolved" or notifier.RANK[a["severity"]] < floor: continue
        for ip in a.get("ips", [a["ip"]]):
            try: ad = ipaddress.ip_address(ip)
            except ValueError: continue
            (skipped if any(ad in n for n in PRIV if ad.version == 4) else ips).add(ip)
    ips = sorted(ips, key=lambda x: (ipaddress.ip_address(x).version, int(ipaddress.ip_address(x))))
    hdr = "REM" if fmt == "windows" else "#"
    head = f"{hdr} AuthRadar block list - review before running, test systems only"
    body = {"iptables": [f"iptables -I INPUT -s {i} -j DROP" for i in ips], "ufw": [f"ufw deny from {i}" for i in ips],
            "nginx": [f"deny {i};" for i in ips], "list": ips,
            "windows": [f'netsh advfirewall firewall add rule name="AuthRadar Block" dir=in action=block remoteip={",".join(ips)}'] if ips else []}.get(fmt, ips)
    return jsonify(text=head + "\n" + "\n".join(body) if ips else "", count=len(ips), skipped=sorted(skipped))

@app.route("/api/ip/<ip>")
def ip_events(ip):
    with LOCK: ev = [e for e in STATE["evlist"] if e["ip"] == ip]
    ev.sort(key=lambda e: e["ts"])
    return jsonify([{"ts": e["ts"].isoformat(), "source": e["source"], "user": e["user"], "event": e["event"]} for e in ev[-200:]])

@app.route("/report.pdf")
def report():
    with LOCK: a = list(STATE["alerts"])
    build_pdf("reports/incident_report.pdf", a, stats())
    return send_file("reports/incident_report.pdf", as_attachment=True)

if __name__ == "__main__":
    threading.Thread(target=monitor, daemon=True).start()
    app.run(host="127.0.0.1", port=5000)
