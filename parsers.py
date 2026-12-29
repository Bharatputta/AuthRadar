import re
from datetime import datetime

def _ev(ts, src, ip, user, event, raw):
    return {"ts": ts, "source": src, "ip": ip, "user": user, "event": event, "raw": raw.strip()}

SSH_FAIL = re.compile(r"^(\w{3}\s+\d+\s[\d:]+).*sshd.*Failed password for (invalid user )?(\S+) from ([\d.]+)")
SSH_BAD  = re.compile(r"^(\w{3}\s+\d+\s[\d:]+).*sshd.*Invalid user (\S+) from ([\d.]+)")
SSH_OK   = re.compile(r"^(\w{3}\s+\d+\s[\d:]+).*sshd.*Accepted \w+ for (\S+) from ([\d.]+)")
WIN      = re.compile(r"^(\S+) EventID=(\d+) Account=(\S+) SourceIP=([\d.]+)")
WEB      = re.compile(r'^([\d.]+) \S+ \S+ \[([^\]]+)\] "(\w+) (\S+)[^"]*" (\d{3})')
APP      = re.compile(r"^(\S+ \S+) (LOGIN_FAILED|LOGIN_OK) user=(\S+) ip=([\d.]+)")

def _syslog(s):  # syslog has no year
    return datetime.strptime(f"{datetime.now().year} {' '.join(s.split())}", "%Y %b %d %H:%M:%S")

def parse_linux(line):
    for rx, kind in ((SSH_FAIL, "fail"), (SSH_OK, "success")):
        m = rx.match(line)
        if m:
            g = m.groups()
            if kind == "fail":
                return _ev(_syslog(g[0]), "linux", g[3], g[2], "invalid_user" if g[1] else "fail", line)
            return _ev(_syslog(g[0]), "linux", g[2], g[1], "success", line)
    m = SSH_BAD.match(line)
    if m: return _ev(_syslog(m[1]), "linux", m[3], m[2], "invalid_user", line)

def parse_windows(line):
    m = WIN.match(line)
    if m and m[2] in ("4624", "4625"):
        return _ev(datetime.fromisoformat(m[1].rstrip("Z")), "windows", m[4], m[3],
                   "fail" if m[2] == "4625" else "success", line)

def parse_web(line):
    m = WEB.match(line)
    if not m: return None
    ts = datetime.strptime(m[2].split()[0], "%d/%b/%Y:%H:%M:%S")
    code, method, path = int(m[5]), m[3], m[4]
    if method == "POST" and "login" in path.lower():
        return _ev(ts, "web", m[1], None, "fail" if code in (401, 403) else "success", line)
    if code in (401, 403, 404):
        return _ev(ts, "web", m[1], None, "web_probe", line)

def parse_app(line):
    m = APP.match(line)
    if m: return _ev(datetime.fromisoformat(m[1]), "app", m[4], m[3],
                     "fail" if m[2] == "LOGIN_FAILED" else "success", line)

PARSERS = {"linux": parse_linux, "windows": parse_windows, "web": parse_web, "app": parse_app}

def parse_file(source, path):
    out = []
    try:
        with open(path, errors="ignore") as f:
            for line in f:
                try:
                    e = PARSERS[source](line)
                except Exception:
                    e = None
                if e: out.append(e)
    except FileNotFoundError:
        pass
    return out

def detect_source(path):
    """Guess the log type by testing each parser on the first 200 lines."""
    best, score = None, 0
    try:
        with open(path, errors="ignore") as f: lines = [next(f) for _ in range(200)]
    except StopIteration: pass
    except FileNotFoundError: return None
    lines = locals().get("lines") or open(path, errors="ignore").readlines()[:200]
    for src, fn in PARSERS.items():
        n = 0
        for l in lines:
            try: n += bool(fn(l))
            except Exception: pass
        if n > score: best, score = src, n
    return best
