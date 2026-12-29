# AuthRadar – Multi-Source Log Analysis & Brute Force Detection

AuthRadar is a Python-based security monitoring project designed to analyze authentication and web access logs and identify suspicious activity, including potential brute-force attacks.

The project provides a simple web interface for monitoring security events and analyzing log data in a controlled lab environment.

## Features

- Multi-source log analysis
- Brute-force activity detection
- Configurable detection rules
- Simulated log generation for testing
- Security event monitoring through a Flask web application
- Report generation
- Notification support

## Technology Stack

- **Language:** Python
- **Backend:** Flask
- **Database:** SQLite
- **Frontend:** HTML, CSS, JavaScript
- **Libraries:** Refer to `requirements.txt`

## Project Structure

```text
AuthRadar/
├── templates/
├── logs/
├── reports/
├── uploads/
├── app.py
├── config.py
├── detect.py
├── gen_logs.py
├── notifier.py
├── parsers.py
├── report.py
├── rules.json
├── simulate.py
└── requirements.txt
```

## Installation and Setup

1. Clone the repository:

```bash
git clone https://github.com/Bharatputta/AuthRadar.git
cd AuthRadar
```

2. Create and activate a virtual environment:

```bash
python -m venv venv
```

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Generate simulated lab logs:

```bash
python gen_logs.py
```

5. Start the application:

```bash
python app.py
```

6. Open the application:

```text
http://127.0.0.1:5000
```

## Security and Testing

AuthRadar is intended for authorized security monitoring and controlled lab testing. Use only systems and log files that you own or have permission to analyze.

## Project Purpose

This project demonstrates practical learning in cybersecurity, Python development, log analysis, security monitoring, and brute-force detection.

---

**Developed by Bharat Putta**

GitHub: [Bharatputta](https://github.com/Bharatputta)
