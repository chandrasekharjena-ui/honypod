#!/bin/bash
set -e

apt-get update -y
apt-get install -y git python3 python3-pip python3-venv authbind libssl-dev libffi-dev \
  build-essential libpython3-dev python3-minimal python3-dev

# Create honeypot user (no shell, no home login)
useradd -r -s /sbin/nologin cowrie || true

# Install Cowrie
mkdir -p /opt/cowrie
chown cowrie:cowrie /opt/cowrie
cd /opt/cowrie
sudo -u cowrie git clone https://github.com/cowrie/cowrie.git .

sudo -u cowrie python3 -m venv cowrie-env
sudo -u cowrie cowrie-env/bin/pip install --upgrade pip
sudo -u cowrie cowrie-env/bin/pip install -r requirements.txt

# Configure Cowrie
cp etc/cowrie.cfg.dist etc/cowrie.cfg

# Bind to port 22 (authbind) and 23 (telnet)
cat >> etc/cowrie.cfg <<'EOF'

[ssh]
enabled = true
listen_endpoints = tcp:2222:interface=0.0.0.0

[telnet]
enabled = true
listen_endpoints = tcp:2223:interface=0.0.0.0
EOF

# Use authbind to forward 22 -> 2222 and 23 -> 2223
touch /etc/authbind/byport/2222
touch /etc/authbind/byport/2223
chown cowrie /etc/authbind/byport/2222
chown cowrie /etc/authbind/byport/2223
chmod 500 /etc/authbind/byport/2222
chmod 500 /etc/authbind/byport/2223

# Redirect real ports to Cowrie ports
iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
iptables -t nat -A PREROUTING -p tcp --dport 23 -j REDIRECT --to-port 2223

# Install logging forwarder for Cloud Logging
pip3 install google-cloud-logging

cat > /opt/honeypot-log-forwarder.py <<'PYEOF'
#!/usr/bin/env python3
"""
Tail Cowrie JSON log and forward events to Google Cloud Logging.
"""
import json
import time
import os
from google.cloud import logging as gcloud_logging

client = gcloud_logging.Client()
logger = client.logger("cowrie-honeypot")

LOG_FILE = "/opt/cowrie/var/log/cowrie/cowrie.json"

def tail_and_forward():
    while not os.path.exists(LOG_FILE):
        time.sleep(5)
    with open(LOG_FILE, "r") as f:
        f.seek(0, 2)  # seek to end
        while True:
            line = f.readline()
            if line:
                try:
                    event = json.loads(line.strip())
                    severity = "WARNING" if event.get("eventid", "").startswith("cowrie.login") else "INFO"
                    logger.log_struct(event, severity=severity)
                except Exception:
                    pass
            else:
                time.sleep(1)

if __name__ == "__main__":
    tail_and_forward()
PYEOF

chmod +x /opt/honeypot-log-forwarder.py

# Systemd unit for Cowrie
cat > /etc/systemd/system/cowrie.service <<'EOF'
[Unit]
Description=Cowrie SSH/Telnet Honeypot
After=network.target

[Service]
User=cowrie
WorkingDirectory=/opt/cowrie
ExecStart=/opt/cowrie/cowrie-env/bin/python bin/cowrie start -n
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

# Systemd unit for log forwarder
cat > /etc/systemd/system/honeypot-logger.service <<'EOF'
[Unit]
Description=Honeypot Cloud Logging Forwarder
After=cowrie.service

[Service]
ExecStart=/usr/bin/python3 /opt/honeypot-log-forwarder.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable cowrie honeypot-logger
systemctl start cowrie honeypot-logger
