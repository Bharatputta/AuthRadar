import time
from datetime import datetime

COUNT = 8   # try 4 first (no alert), then 8
IP = "203.0.113.99"
for i in range(COUNT):
    t = datetime.now().strftime("%b %d %H:%M:%S")
    with open("logs/auth.log", "a") as f:
        f.write(f"{t} lab sshd[1]: Failed password for root from {IP} port 22 ssh2\n")
    print("failed attempt", i + 1)
    time.sleep(1)
