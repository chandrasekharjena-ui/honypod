# Honeypod Architecture

Honeypod emulates common attack-surface services across three deployments — local Docker, AWS, and GCP. All deployments share the same detection logic; only the log-shipping and alerting pipeline changes.

---

## Component Overview

| Component | Purpose |
|---|---|
| **Cowrie** | SSH/Telnet honeypot — records credentials, commands, and file transfers |
| **OpenCanary** | Multi-protocol honeypot — FTP, HTTP, MySQL, MSSQL, RDP, VNC, SNMP, port scan detection |
| **Alerter** | Watches honeypot logs, enriches attacker IPs, and sends HTML email alerts |

---

## Option 1 — Local Docker

All three components run as Docker containers sharing named log volumes.

```
                       ┌──────────────────────────────────────────────────┐
                       │                  Docker Host                     │
                       │                                                  │
  Attacker ──────────► │  ┌──────────┐  ┌─────────────┐                  │
  (port 22/23)         │  │  Cowrie  │  │ OpenCanary  │                  │
  Attacker ──────────► │  │ :22 :23  │  │ :21 :80 ... │                  │
  (port 21/80/...)     │  └────┬─────┘  └──────┬──────┘                  │
                       │       │ cowrie_logs    │ opencanary_logs         │
                       │       │ (Docker vol)   │ (Docker vol)            │
                       │       └────────────────┘                        │
                       │                │                                 │
                       │         ┌──────▼──────┐                         │
                       │         │   Alerter   │  ← reads both volumes   │
                       │         │  (Python)   │                         │
                       │         └──────┬──────┘                         │
                       └────────────────┼─────────────────────────────── ┘
                                        │ HTTPS (port 443)
                                        ▼
                               ┌─────────────────┐
                               │    SendGrid API  │  → email to operator
                               └─────────────────┘
```

### Data flow

1. Attacker connects to a honeypot port.
2. Cowrie / OpenCanary appends a JSON line to its log file (mounted Docker volume).
3. The Alerter container has read-only access to both log volumes.
4. The Alerter `tail()`s each log file, blocking until new lines appear.
5. Each new line is parsed, the source IP is enriched via ip-api.com, and a HTML email is sent via SendGrid.

### Log paths (inside containers)

| Log | Container path | Host volume |
|---|---|---|
| Cowrie JSON | `/cowrie/var/log/cowrie/cowrie.json` | `cowrie_logs` |
| OpenCanary JSON | `/var/log/opencanary/opencanary.log` | `opencanary_logs` |
| Alerter reads | `/logs/cowrie/cowrie.json` | `cowrie_logs` (ro) |
| Alerter reads | `/logs/opencanary/opencanary.log` | `opencanary_logs` (ro) |

---

## Option 2 — AWS

```
  Attacker ──────────► EC2 instance (Debian 12, t3.micro)
                         │
                         │  Cowrie writes to
                         │  /opt/cowrie/var/log/cowrie/cowrie.json
                         │
                         ▼
                       CloudWatch Agent
                         │  ships JSON lines to
                         ▼
                       CloudWatch Log Group  (/honeypot/cowrie)
                         │
                         │  Metric filter (matches all log events)
                         ▼
                       Lambda Function  (Python 3.11)
                         │  reads base64+gzip CloudWatch log data
                         │  enriches IP via ip-api.com
                         │  reads SendGrid key from Secrets Manager
                         ▼
                       SendGrid API  →  email to operator
```

### Key resources

| Resource | Purpose |
|---|---|
| VPC + public subnet | Isolated network for the honeypot |
| Security group | All honeypot ports open inbound from `0.0.0.0/0`; outbound HTTPS only |
| EC2 (Debian 12) | Runs Cowrie + CloudWatch agent |
| CloudWatch log group | `/honeypot/cowrie` — receives Cowrie JSON lines |
| CloudWatch metric filter | Triggers Lambda on every log event |
| Lambda (Python 3.11) | Processes log events, enriches IPs, sends email |
| Secrets Manager | Stores `SENDGRID_API_KEY` — Lambda fetches it at runtime |
| IAM role | Grants Lambda access to Secrets Manager and CloudWatch Logs |

### Lambda payload format

CloudWatch delivers log data gzip-compressed and base64-encoded:

```python
compressed = base64.b64decode(event["awslogs"]["data"])
log_data   = json.loads(gzip.decompress(compressed))
# log_data["logEvents"] → list of {"id": ..., "timestamp": ..., "message": "<JSON>"}
```

---

## Option 3 — GCP

```
  Attacker ──────────► Compute Engine VM (Debian 12, e2-small)
                         │
                         │  Cowrie writes to
                         │  /opt/cowrie/var/log/cowrie/cowrie.json
                         │
                         ▼
                       Log forwarder (Python script on VM)
                         │  tail()s cowrie.json, sends lines to
                         ▼
                       Cloud Logging
                         │
                         │  Log sink (filter: all entries)
                         ▼
                       Pub/Sub topic  (honeypot-logs)
                         │
                         │  triggers
                         ▼
                       Cloud Function  (Python 3.11)
                         │  decodes base64 Pub/Sub message
                         │  enriches IP via ip-api.com
                         │  reads SendGrid key from Secret Manager
                         ▼
                       SendGrid API  →  email to operator
```

### Key resources

| Resource | Purpose |
|---|---|
| VPC + custom subnet | Isolated network |
| Firewall rules | All honeypot ports open inbound; outbound HTTPS only |
| Compute Engine VM | Runs Cowrie + log forwarder script |
| Cloud Logging | Receives Cowrie JSON lines from the forwarder |
| Log sink | Routes all log entries to Pub/Sub |
| Pub/Sub topic | `honeypot-logs` — event bus between Cloud Logging and Cloud Function |
| Cloud Function (Python 3.11) | Decodes events, enriches IPs, sends email |
| Secret Manager | Stores `SENDGRID_API_KEY` |
| GCS bucket | Stores Cloud Function source code for deployment |
| Service account | Grants Cloud Function access to Secret Manager |

### Pub/Sub payload format

```python
import base64, json
raw   = base64.b64decode(event["data"]).decode("utf-8")
entry = json.loads(raw)
# entry["jsonPayload"] or entry["textPayload"] contains the Cowrie JSON line
```

---

## Network Design

| Direction | Rule | Reason |
|---|---|---|
| Inbound | All honeypot ports open from `0.0.0.0/0` | Honeypot must be discoverable by internet scanners |
| Outbound | HTTPS (443) only | Prevents honeypot being used as a jump host or for lateral movement |

### Ports exposed

| Port | Protocol | Service emulated |
|---|---|---|
| 22 | TCP | SSH (Cowrie) |
| 23 | TCP | Telnet (Cowrie) |
| 21 | TCP | FTP (OpenCanary) |
| 80 | TCP | HTTP (OpenCanary) |
| 8080 | TCP | HTTP alt / proxy (OpenCanary) |
| 1433 | TCP | MSSQL (OpenCanary) |
| 3306 | TCP | MySQL (OpenCanary) |
| 3389 | TCP | RDP (OpenCanary) |
| 5900 | TCP | VNC (OpenCanary) |
| 161 | UDP | SNMP (OpenCanary) |

---

## Security Hardening

- **IMDSv2** (AWS) — instance metadata access requires session tokens; v1 disabled.
- **Shielded VM** (GCP) — secure boot, vTPM, and integrity monitoring enabled.
- **EBS encryption** (AWS) — root volume encrypted at rest.
- **Secrets Management** — SendGrid API key is never embedded in Terraform state; it is stored in Secrets Manager / Secret Manager and fetched at Lambda/Function runtime.
- **No operator SSH keys** — SSH port 22 is handled entirely by Cowrie. Never add your own SSH key to these instances.
