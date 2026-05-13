"""
Generate realistic demo log files for testing LogSentinel.

Usage:
    python generate_demo_logs.py

Outputs:
    demo_auth.log    — SSH auth log with brute force + normal sessions
    demo_access.log  — Web access log with SQLi, XSS, scanning, normal traffic
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

SEED = 42
random.seed(SEED)

BASE_TIME = datetime(2026, 5, 13, 6, 0, 0)


def ts(offset_seconds: int) -> str:
    t = BASE_TIME + timedelta(seconds=offset_seconds)
    return t.strftime("%b %d %H:%M:%S").replace(" 0", "  ")  # syslog format


def web_ts(offset_seconds: int) -> str:
    t = BASE_TIME + timedelta(seconds=offset_seconds)
    return t.strftime("%d/%b/%Y:%H:%M:%S +0000")


# ── Auth log generation ───────────────────────────────────────────────────────

def gen_auth_log(path: Path) -> None:
    lines = []
    t = 0

    # Normal admin login at startup
    lines.append(f"May 13 06:00:10 web01 sshd[1001]: Accepted publickey for deploy from 10.0.0.5 port 44111 ssh2")

    # Brute force attempt from attacker 1
    bf_ip = "185.220.101.42"
    usernames = ["root", "admin", "ubuntu", "oracle", "pi", "test", "guest", "www-data", "postgres", "jenkins"]
    t = 120
    for i, user in enumerate(usernames * 3):
        lines.append(
            f"{ts(t + i*2)} web01 sshd[{2000+i}]: Failed password for {'invalid user ' if user not in ['root','admin'] else ''}{user} from {bf_ip} port {50000+i} ssh2"
        )
    t += len(usernames) * 6 + 30
    lines.append(f"{ts(t)} web01 sshd[2999]: error: maximum authentication attempts exceeded for root from {bf_ip} port 59999 ssh2")

    # User enumeration from attacker 2
    enum_ip = "203.0.113.200"
    t = 600
    for i, user in enumerate(["tomcat", "hadoop", "spark", "elasticsearch", "kibana", "mongodb"]):
        lines.append(f"{ts(t + i*3)} web01 sshd[{3000+i}]: Invalid user {user} from {enum_ip}")

    # Legitimate logins throughout the day
    legit_ips = ["10.0.0.5", "10.0.0.12", "172.16.0.8"]
    for i in range(10):
        ip = random.choice(legit_ips)
        user = random.choice(["alice", "bob", "deploy", "sysadmin"])
        t_offset = random.randint(1000, 7200)
        lines.append(f"{ts(t_offset)} web01 sshd[{4000+i}]: Accepted password for {user} from {ip} port {random.randint(40000, 60000)} ssh2")

    # Distributed brute force (CRITICAL threshold)
    dist_ip = "91.108.4.5"
    t = 2400
    for i in range(25):
        lines.append(
            f"{ts(t + i)} web01 sshd[{5000+i}]: Failed password for root from {dist_ip} port {60000+i} ssh2"
        )

    lines.sort()
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"  Generated {len(lines):>4} lines  ->  {path}")


# ── Web access log generation ─────────────────────────────────────────────────

NORMAL_PATHS = ["/", "/index.html", "/about", "/products", "/contact", "/api/status",
                "/static/main.js", "/static/style.css", "/favicon.ico", "/api/products"]
NORMAL_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0",
]


def gen_web_log(path: Path) -> None:
    lines = []
    t = 0

    # Normal traffic
    normal_ips = [f"192.168.1.{i}" for i in range(10, 60)]
    for _ in range(200):
        ip = random.choice(normal_ips)
        p = random.choice(NORMAL_PATHS)
        ua = random.choice(NORMAL_UAS)
        status = random.choices([200, 200, 200, 304, 404], weights=[70, 10, 5, 10, 5])[0]
        size = random.randint(200, 12000)
        t += random.randint(1, 30)
        lines.append(
            f'{ip} - - [{web_ts(t)}] "GET {p} HTTP/1.1" {status} {size} "-" "{ua}"'
        )

    # SQLi campaign
    sqli_ip = "185.220.101.77"
    sqli_payloads = [
        "/products?id=1' OR '1'='1",
        "/login?user=admin'--",
        "/search?q=1 UNION SELECT 1,username,password FROM users--",
        "/api/users?id=1 AND 1=1",
        "/catalog?cat=1;DROP TABLE users--",
    ]
    t = 400
    for i, payload in enumerate(sqli_payloads):
        lines.append(
            f'{sqli_ip} - - [{web_ts(t + i*3)}] "GET {payload} HTTP/1.1" '
            f'{random.choice([200, 500])} {random.randint(100, 2000)} "-" "sqlmap/1.7.9"'
        )

    # XSS attempt
    xss_ip = "198.18.0.50"
    xss_payloads = [
        "/search?q=<script>alert(document.cookie)</script>",
        '/comment?text=<img src=x onerror="alert(1)">',
        "/profile?name=<iframe src=javascript:alert(1)>",
    ]
    t = 800
    for i, payload in enumerate(xss_payloads):
        lines.append(
            f'{xss_ip} - - [{web_ts(t + i*2)}] "GET {payload} HTTP/1.1" 200 512 "-" "python-requests/2.28.2"'
        )

    # Path traversal
    traversal_ip = "203.0.113.99"
    traversal_paths = [
        "/../../../etc/passwd",
        "/../../etc/shadow",
        "/download?file=../../../etc/hosts",
        "/img/../../../proc/self/environ",
    ]
    t = 1200
    for i, p in enumerate(traversal_paths):
        lines.append(
            f'{traversal_ip} - - [{web_ts(t + i*4)}] "GET {p} HTTP/1.1" 400 256 "-" "Nikto/2.1.6"'
        )

    # Directory scanning (high 404 rate)
    scan_ip = "45.33.32.156"
    scan_paths = [
        "/wp-admin", "/wp-login.php", "/phpmyadmin", "/.env", "/config.php",
        "/.git/config", "/backup.zip", "/admin", "/administrator", "/shell.php",
        "/xmlrpc.php", "/cgi-bin/", "/server-status", "/actuator/health", "/api/v1/admin",
        "/.htpasswd", "/web.config", "/robots.txt", "/sitemap.xml", "/.DS_Store",
        "/phpinfo.php", "/test.php", "/install.php", "/setup.php", "/db.php",
        "/upload.php", "/console", "/manager/html",
    ]
    t = 1500
    for i, p in enumerate(scan_paths):
        lines.append(
            f'{scan_ip} - - [{web_ts(t + i)}] "GET {p} HTTP/1.1" 404 256 "-" "gobuster/3.4.0"'
        )

    # More normal traffic interspersed
    for _ in range(150):
        ip = random.choice(normal_ips)
        p = random.choice(NORMAL_PATHS)
        ua = random.choice(NORMAL_UAS)
        size = random.randint(200, 12000)
        t += random.randint(1, 20)
        lines.append(
            f'{ip} - - [{web_ts(t)}] "POST /api/login HTTP/1.1" 200 {size} "-" "{ua}"'
        )

    lines.sort()
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"  Generated {len(lines):>4} lines  ->  {path}")


# ── Main ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    out = Path(".")
    print("Generating demo log files …")
    gen_auth_log(out / "demo_auth.log")
    gen_web_log(out / "demo_access.log")
    print("\nDone! Now run:")
    print("  python -m logsentinel serve")
    print("  python -m logsentinel ingest demo_auth.log")
    print("  python -m logsentinel ingest demo_access.log")
    print("  open http://localhost:8000")
