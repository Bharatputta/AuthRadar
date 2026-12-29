"""Writes SIMULATED logs (fake IPs/users) for demo. No network traffic is generated."""
import random
from datetime import datetime, timedelta
random.seed(7)
now = datetime.now().replace(microsecond=0) - timedelta(minutes=20)
users = ["root", "admin", "alice", "bob", "carol", "dave", "test", "guest"]
ssh, win, web, app = [], [], [], []
def t(n): return now + timedelta(seconds=n)
def sysl(d): return d.strftime("%b %d %H:%M:%S")
# 1. SSH brute force from one IP (also hits web = correlation)
for i in range(30):
    ssh.append(f"{sysl(t(i*3))} lab sshd[1]: Failed password for root from 203.0.113.50 port 4{i} ssh2")
ssh.append(f"{sysl(t(100))} lab sshd[1]: Accepted password for root from 203.0.113.50 port 55 ssh2")
for i in range(40):
    web.append(f'203.0.113.50 - - [{t(200+i).strftime("%d/%b/%Y:%H:%M:%S")} +0000] "POST /login HTTP/1.1" 401 512')
# 2. Password spraying
for i, u in enumerate(users * 2):
    win.append(f"{t(300+i*5).isoformat()}Z EventID=4625 Account={u} SourceIP=198.51.100.9")
win.append(f"{t(500).isoformat()}Z EventID=4624 Account=alice SourceIP=10.0.0.5")
# 3. Account enumeration
for i, u in enumerate(["john", "mike", "oracle", "ftp", "git", "svc"]):
    ssh.append(f"{sysl(t(600+i*4))} lab sshd[1]: Failed password for invalid user {u} from 192.0.2.77 port 22 ssh2")
# 4. Distributed brute force on 'admin'
for i in range(8):
    for k in range(2):
        app.append(f"{t(700+i*10+k).isoformat(sep=' ')} LOGIN_FAILED user=admin ip=198.18.0.{i+1}")
# 5. Web path scanning
for i, p in enumerate(["/admin", "/.env", "/wp-login.php", "/phpmyadmin", "/backup.zip"] * 3):
    web.append(f'192.0.2.99 - - [{t(900+i).strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {p} HTTP/1.1" 404 120')
# Benign noise
for i in range(15):
    web.append(f'10.0.0.{i+2} - - [{t(i*20).strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET /index.html HTTP/1.1" 200 900')
for name, lines in (("auth.log", ssh), ("windows.log", win), ("access.log", web), ("app.log", app)):
    open(f"logs/{name}", "w").write("\n".join(lines) + "\n")
print("Simulated logs written to logs/")
