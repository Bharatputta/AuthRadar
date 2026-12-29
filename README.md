# AuthRadar – Multi-Source Log Analysis & Brute Force Detection
    pip install -r requirements.txt
    python gen_logs.py     # simulated lab logs (fake IPs)
    python app.py          # open http://127.0.0.1:5000
Point `LOG_FILES` in config.py at real files (e.g. /var/log/auth.log) from your OWN lab machines.
Tune thresholds in `RULES`. Only analyse systems you own or are authorised to test.
