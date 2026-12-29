import smtplib, urllib.parse, urllib.request, time
from email.message import EmailMessage
from config import ALERTING

RANK = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
SENT, NOTICES = set(), []          # SENT resets on restart

def channels():
    return [n for n in ("email", "telegram") if ALERTING[n]["enabled"]]

def _email(subject, body):
    c = ALERTING["email"]; m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject, c["user"], c["to"]; m.set_content(body)
    with smtplib.SMTP(c["host"], c["port"], timeout=15) as s:
        s.starttls(); s.login(c["user"], c["password"]); s.send_message(m)

def _telegram(subject, body):
    c = ALERTING["telegram"]
    data = urllib.parse.urlencode({"chat_id": c["chat_id"], "text": f"{subject}\n\n{body}"}).encode()
    urllib.request.urlopen(f"https://api.telegram.org/bot{c['token']}/sendMessage", data, timeout=15).read()

def send_all(subject, body):
    res = {}
    for name in channels():
        try:
            {"email": _email, "telegram": _telegram}[name](subject, body); res[name] = "sent"
        except Exception as ex:
            res[name] = f"failed: {type(ex).__name__}: {str(ex)[:80]}"
    if not res: res["none"] = "No channel enabled - edit ALERTING in config.py"
    NOTICES.append({"time": time.strftime("%H:%M:%S"), "subject": subject, "result": res})
    del NOTICES[:-20]
    return res

def process(alerts):
    """Send one digest per scan containing only alerts not notified before."""
    if not channels(): return
    floor = RANK[ALERTING["min_severity"]]
    new = []
    for a in alerts:
        key = f"{a['rule']}|{a['ip']}|{a['user']}"
        if RANK[a["severity"]] >= floor and key not in SENT and a.get("status") != "Resolved":
            SENT.add(key); new.append(a)
    if new:
        lines = [f"[{a['severity']}] {a['rule']} | IP {a['ip']} | target {a['user']} | {a['count']} events | {a['detail']}" for a in new]
        send_all(f"AuthRadar: {len(new)} new {ALERTING['min_severity']}+ alert(s)", "\n".join(lines))
