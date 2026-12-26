import os
import subprocess

PANEL_DIR = os.path.dirname(os.path.abspath(__file__))
PORT_FILE = os.path.join(PANEL_DIR, "panel_port.txt")
SSL_DIR = "/etc/vpnpanel/ssl"
CERT_FILE = os.path.join(SSL_DIR, "panel.crt")
KEY_FILE = os.path.join(SSL_DIR, "panel.key")


def _get_port():
    try:
        if os.path.exists(PORT_FILE):
            with open(PORT_FILE, "r") as f:
                p = int(f.read().strip())
                if 1 <= p <= 65535:
                    return p
    except Exception:
        pass
    return 9090


def _ensure_ssl():
    try:
        os.makedirs(SSL_DIR, mode=0o700, exist_ok=True)
        if not (os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE)):
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", KEY_FILE, "-out", CERT_FILE,
                    "-subj", "/CN=MHPanel Panel", "-days", "3650",
                ],
                check=False,
                capture_output=True,
                timeout=30,
            )
            if os.path.exists(KEY_FILE):
                os.chmod(KEY_FILE, 0o600)
            if os.path.exists(CERT_FILE):
                os.chmod(CERT_FILE, 0o644)
    except Exception:
        pass


_ensure_ssl()

bind = f"0.0.0.0:{_get_port()}"
# Single process preserves in-memory caches, locks, and background daemon threads
# without duplicating RAM across multiple workers on low-memory VPS nodes.
workers = 1
worker_class = "gthread"
threads = min(12, max(6, (os.cpu_count() or 1) * 6))
keepalive = 20
timeout = 120
graceful_timeout = 15
backlog = 512
accesslog = None
errorlog = "-"
loglevel = "warning"

if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
    certfile = CERT_FILE
    keyfile = KEY_FILE
