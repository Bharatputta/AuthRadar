# Detection rules - edit these to tune the engine
RULES = {
    "brute_force":   {"threshold": 5,  "window_sec": 120},  # fails from one IP
    "spraying":      {"min_users": 4,  "window_sec": 300},  # one IP, many accounts
    "enumeration":   {"min_users": 4,  "window_sec": 300},  # invalid usernames
    "distributed":   {"min_ips": 4,    "window_sec": 600},  # one account, many IPs
    "web_scan":      {"threshold": 10, "window_sec": 120},  # 401/403/404 bursts
    "off_hours":     {"start": 0, "end": 5},                # successful login window
}
LOG_FILES = {"linux": "logs/auth.log", "windows": "logs/windows.log",
             "web": "logs/access.log", "app": "logs/app.log"}
POLL_SECONDS = 5
DB = "authradar.db"

# ---- Alert notifications (set enabled=True and fill in) ----
import os
ALERTING = {
    "min_severity": "Critical",          # Low / Medium / High / Critical
    "email": {"enabled": False, "host": "smtp.gmail.com", "port": 587, "user": "your@gmail.com",
              "password": os.environ.get("AUTHRADAR_SMTP_PASS", ""),   # Gmail needs an App Password
              "to": "you@example.com"},
"telegram": {"enabled": True, "token": "your token", "chat_id": "1979765709"},
}
