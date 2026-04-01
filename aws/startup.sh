#!/bin/bash
set -e

apt-get update -y
apt-get install -y git python3 python3-pip python3-venv authbind libssl-dev libffi-dev \
  build-essential libpython3-dev python3-minimal python3-dev curl unzip

# ── Cowrie ──────────────────────────────────────────────────────────────────
useradd -r -s /sbin/nologin cowrie || true

mkdir -p /opt/cowrie
chown cowrie:cowrie /opt/cowrie
cd /opt/cowrie
sudo -u cowrie git clone https://github.com/cowrie/cowrie.git .

sudo -u cowrie python3 -m venv cowrie-env
sudo -u cowrie cowrie-env/bin/pip install --upgrade pip
sudo -u cowrie cowrie-env/bin/pip install -r requirements.txt

cp etc/cowrie.cfg.dist etc/cowrie.cfg

cat >> etc/cowrie.cfg <<'EOF'

[ssh]
enabled = true
listen_endpoints = tcp:2222:interface=0.0.0.0

[telnet]
enabled = true
listen_endpoints = tcp:2223:interface=0.0.0.0
EOF

touch /etc/authbind/byport/2222 /etc/authbind/byport/2223
chown cowrie /etc/authbind/byport/2222 /etc/authbind/byport/2223
chmod 500 /etc/authbind/byport/2222 /etc/authbind/byport/2223

iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
iptables -t nat -A PREROUTING -p tcp --dport 23 -j REDIRECT --to-port 2223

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

# ── CloudWatch Agent ─────────────────────────────────────────────────────────
curl -sO https://s3.amazonaws.com/amazoncloudwatch-agent/debian/amd64/latest/amazon-cloudwatch-agent.deb
dpkg -i amazon-cloudwatch-agent.deb

# Get instance region from IMDSv2
TOKEN=$(curl -sX PUT "http://169.254.169.254/latest/api/token" \
  -H "X-aws-ec2-metadata-token-ttl-seconds: 60")
INSTANCE_ID=$(curl -sH "X-aws-ec2-metadata-token: $TOKEN" \
  http://169.254.169.254/latest/meta-data/instance-id)

mkdir -p /opt/aws/amazon-cloudwatch-agent/etc
cat > /opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json <<EOF
{
  "logs": {
    "logs_collected": {
      "files": {
        "collect_list": [
          {
            "file_path": "/opt/cowrie/var/log/cowrie/cowrie.json",
            "log_group_name": "${log_group}",
            "log_stream_name": "$INSTANCE_ID",
            "timezone": "UTC"
          }
        ]
      }
    }
  }
}
EOF

/opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl \
  -a fetch-config \
  -m ec2 \
  -c file:/opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json \
  -s

# ── Start services ───────────────────────────────────────────────────────────
systemctl daemon-reload
systemctl enable cowrie
systemctl start cowrie
