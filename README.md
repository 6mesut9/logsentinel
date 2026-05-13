# LogSentinel

**Real-time security log analysis & threat detection platform**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.111-009688.svg)](https://fastapi.tiangolo.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-red.svg)](https://attack.mitre.org)

LogSentinel ingests SSH `auth.log` and Apache/Nginx web access logs, detects threats in real time using Sigma-style YAML rules **and** an unsupervised ML anomaly detector (Isolation Forest), then surfaces everything in a live web dashboard.

---

## Features

| Capability | Details |
|---|---|
| **Multi-format log parsing** | SSH `auth.log`, Apache/Nginx Combined Log Format |
| **Rule-based detection** | Sigma-inspired YAML rules with sliding-window counters |
| **ML anomaly detection** | Isolation Forest on per-IP behavioral features (request rate, error rate, method diversity, …) |
| **MITRE ATT&CK mapping** | Every rule maps to a tactic + technique ID |
| **REST API** | FastAPI — interactive docs at `/docs` |
| **Web dashboard** | Dark-theme SPA: timeline chart, severity distribution, top attackers, live alert table |
| **CLI** | `logsentinel ingest`, `alerts`, `stats`, `serve` — powered by Typer + Rich |
| **Docker** | Single `docker-compose up` |

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                      LogSentinel                        │
│                                                         │
│  CLI / HTTP upload                                      │
│        │                                                │
│        ▼                                                │
│  ┌──────────────┐     ┌─────────────────────────────┐  │
│  │  Log Parsers │────▶│   Threat Detector           │  │
│  │  auth_log.py │     │   (sliding-window rules)    │  │
│  │  web_log.py  │     └──────────────┬──────────────┘  │
│  └──────────────┘                    │                  │
│                                      ▼                  │
│                             ┌────────────────┐          │
│                             │  SQLite / DB   │          │
│                             │  (LogEntry,    │          │
│                             │   Alert)       │          │
│                             └───────┬────────┘          │
│                                     │                   │
│  ┌──────────────────────────────────┤                   │
│  │                                  ▼                   │
│  │  ML Engine (Isolation Forest)  Stats / Timeline API  │
│  │  trains on last 24h of logs    alerts API            │
│  └─────────────────────────────────────────────────────┘
│                                                         │
│  Frontend: Chart.js dashboard  ◀── /api/* REST          │
└─────────────────────────────────────────────────────────┘
```

---

## Quick Start

### Docker (recommended)

```bash
git clone https://github.com/6mesut9/logsentinel.git
cd logsentinel
docker-compose up --build
```

Open **http://localhost:8000** in your browser.

### Manual Setup

```bash
git clone https://github.com/6mesut9/logsentinel.git
cd logsentinel

python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows:
.venv\Scripts\activate

pip install -r requirements.txt

# Start the server
python -m logsentinel serve

# In a second terminal — generate demo logs and ingest them
python generate_demo_logs.py
python -m logsentinel ingest demo_auth.log
python -m logsentinel ingest demo_access.log
```

Open **http://localhost:8000** — you should see alerts populated in the dashboard.

---

## CLI Usage

```bash
# Ingest a real log file
logsentinel ingest /var/log/auth.log

# View active alerts (optionally filtered)
logsentinel alerts --severity HIGH
logsentinel alerts --ml          # ML-detected anomalies only

# Dashboard summary in terminal
logsentinel stats

# Start server with auto-reload (dev mode)
logsentinel serve --reload
```

---

## Detection Rules

Rules live in `rules/*.yaml` and follow a simple schema:

```yaml
rules:
  - name: SSH Brute Force
    description: Multiple failed SSH password attempts from the same IP
    log_type: auth
    event_types:
      - failed_password
    threshold: 5          # events required to trigger
    window_seconds: 60    # sliding time window
    severity: HIGH
    mitre_tactic: TA0006
    mitre_technique: T1110.001
```

Add your own rules by dropping a new `.yaml` file into the `rules/` directory and restarting.

---

## MITRE ATT&CK Coverage

| Rule | Tactic | Technique |
|---|---|---|
| SSH Brute Force | Credential Access (TA0006) | T1110.001 |
| SSH Invalid User Enumeration | Reconnaissance (TA0043) | T1592.004 |
| SSH Max-Auth Exceeded | Credential Access (TA0006) | T1110.003 |
| Distributed SSH Brute Force | Credential Access (TA0006) | T1110.004 |
| SQL Injection Attempt | Collection (TA0009) | T1190 |
| XSS Attempt | Collection (TA0009) | T1190 |
| Path Traversal Attempt | Collection (TA0009) | T1083 |
| Web Directory Enumeration | Reconnaissance (TA0043) | T1595.003 |
| Automated Web Scanner | Reconnaissance (TA0043) | T1595.002 |
| ML: Behavioral Anomaly | — | (statistical outlier) |

---

## ML Anomaly Detection

For every unique IP observed in the last 24 hours, LogSentinel computes a feature vector:

| Feature | Description |
|---|---|
| `request_count` | Total events in window |
| `unique_paths` | Number of distinct URL paths |
| `error_rate` | Fraction of 4xx/5xx responses |
| `avg_req_interval_s` | Mean seconds between requests |
| `std_req_interval_s` | Variance of request timing |
| `method_diversity` | Distinct HTTP methods used |
| `avg_payload_bytes` | Average response size |
| `failed_auth_count` | Failed SSH logins |

An **Isolation Forest** (scikit-learn, `contamination=0.05`) is trained on these features after each batch ingest. IPs with abnormally low anomaly scores are flagged as `ML: Behavioral Anomaly` alerts.

---

## API Reference

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/ingest` | Upload log file (multipart/form-data) |
| `GET` | `/api/alerts` | List alerts (`?severity=HIGH&is_ml=true`) |
| `DELETE` | `/api/alerts/{id}` | Dismiss alert |
| `POST` | `/api/alerts/{id}/escalate` | Escalate severity by one level |
| `GET` | `/api/stats` | Aggregated statistics |
| `GET` | `/api/timeline` | Hourly alert counts (`?hours=24`) |
| `GET` | `/health` | Health check |
| `GET` | `/docs` | Interactive Swagger UI |

---

## Running Tests

```bash
pip install pytest
pytest tests/ -v
```

---

## Project Structure

```
logsentinel/
├── logsentinel/
│   ├── api/
│   │   ├── main.py               # FastAPI app
│   │   └── routes/
│   │       ├── alerts.py
│   │       ├── ingest.py
│   │       └── stats.py
│   ├── core/
│   │   ├── parsers/
│   │   │   ├── auth_log.py       # SSH/auth.log parser
│   │   │   └── web_log.py        # Apache/Nginx parser + attack classification
│   │   ├── detector.py           # Sliding-window rule engine
│   │   ├── ml_engine.py          # Isolation Forest anomaly detection
│   │   └── rule_loader.py        # YAML rule loader
│   ├── db/
│   │   ├── database.py
│   │   └── models.py             # SQLAlchemy ORM models
│   └── cli.py                    # Typer CLI
├── rules/
│   ├── ssh_brute_force.yaml
│   ├── web_attacks.yaml
│   └── recon.yaml
├── frontend/
│   ├── index.html
│   └── static/
│       ├── app.js
│       └── style.css
├── tests/
│   ├── test_parsers.py
│   ├── test_detector.py
│   └── sample_logs/
├── generate_demo_logs.py
├── docker-compose.yml
└── Dockerfile
```

---

## Disclaimer

LogSentinel is a **defensive** security tool designed for log monitoring and threat detection on systems you own or are authorized to monitor. Do not use it to analyze systems without explicit permission.

---

## License

MIT — see [LICENSE](LICENSE).
