# Honeypod

A containerized honeypot system with cloud deployment support for AWS and GCP. Captures and alerts on attacker activity across common attack-surface ports.

> **Important:** Deploy only on systems and networks you own or have explicit written authorization to test.

---

## Architecture

```
┌─────────────────────────────────────────────────┐
│                  Docker Host                    │
│                                                 │
│  ┌──────────┐  ┌─────────────┐  ┌───────────┐  │
│  │  Cowrie  │  │ OpenCanary  │  │  Alerter  │  │
│  │ SSH/Telnet│  │Multi-service│  │IP enrichment│ │
│  │ :22 :23  │  │:21 :80 :8080│  │+ SendGrid │  │
│  │          │  │:1433 :3306  │  │  emails   │  │
│  │          │  │:3389 :5900  │  │           │  │
│  └────┬─────┘  └──────┬──────┘  └─────▲─────┘  │
│       │               │               │        │
│       └───────────────┴── logs ───────┘        │
└─────────────────────────────────────────────────┘
```

### Services

| Service | Role | Ports |
|---|---|---|
| **Cowrie** | SSH/Telnet honeypot — logs commands, credentials, file transfers | 22, 23 |
| **OpenCanary** | Multi-protocol honeypot | 21 (FTP), 80/8080 (HTTP), 1433 (MSSQL), 3306 (MySQL), 3389 (RDP), 5900 (VNC), 161/udp (SNMP) |
| **Alerter** | Tails logs, enriches IPs via ip-api.com, sends HTML email alerts via SendGrid | — |

Alert emails include attacker IP geolocation, ISP/ASN, proxy/VPN/hosting flags, rDNS, and links to Shodan, VirusTotal, and AbuseIPDB.

---

## Prerequisites

- Docker and Docker Compose
- A [SendGrid](https://sendgrid.com) account with a verified sender email
- (Cloud deployments) Terraform >= 1.5, AWS CLI or GCP SDK authenticated

---

## Option 1 — Local Docker Deployment

### 1. Configure environment

```bash
cd docker
cp .env.example .env
```

Edit `.env`:

```env
ALERT_EMAIL=you@example.com          # where alerts are sent
FROM_EMAIL=honeypot@yourdomain.com   # must be verified in SendGrid
SENDGRID_API_KEY=SG.xxxxxxxxxxxx     # your SendGrid API key
```

### 2. Start the stack

```bash
docker compose up -d
```

### 3. Verify services are running

```bash
docker compose ps
docker compose logs -f alerter
```

### 4. Stop the stack

```bash
docker compose down
```

---

## Option 2 — AWS Deployment (Terraform)

Provisions an EC2 instance (default: `t3.micro`, `us-east-1`) with a VPC, security group open on all honeypot ports, CloudWatch log shipping, and a Lambda function for alerting.

### 1. Configure variables

```bash
cd aws
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`:

```hcl
region           = "us-east-1"
instance_type    = "t3.micro"
alert_email      = "you@example.com"
from_email       = "honeypot@yourdomain.com"
sendgrid_api_key = "SG.xxxxxxxxxxxx"
```

### 2. Deploy

```bash
terraform init
terraform plan
terraform apply
```

### 3. Outputs

After apply, Terraform prints:

| Output | Description |
|---|---|
| `honeypot_public_ip` | EC2 public IP |
| `honeypot_public_dns` | EC2 public DNS |
| `cloudwatch_log_group` | CloudWatch log group for Cowrie |
| `lambda_function` | Lambda function name for alerts |

> **Note:** SSH to this instance is handled by Cowrie. Do NOT add your own SSH keys.

### 4. Destroy

```bash
terraform destroy
```

---

## Option 3 — GCP Deployment (Terraform)

Provisions a Compute Engine VM (default: `e2-small`, `us-central1`), VPC, Cloud Logging, a GCS bucket for logs, Pub/Sub, and a Cloud Function for alerting.

### 1. Configure variables

```bash
cd gcp
cp terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars`:

```hcl
project_id       = "your-gcp-project-id"
region           = "us-central1"
zone             = "us-central1-a"
machine_type     = "e2-small"
alert_email      = "you@example.com"
from_email       = "honeypot@yourdomain.com"   # must be verified in SendGrid
sendgrid_api_key = "SG.xxxxxxxxxxxx"
```

### 2. Deploy

```bash
terraform init
terraform plan
terraform apply
```

### 3. Outputs

| Output | Description |
|---|---|
| `honeypot_public_ip` | VM external IP |
| `honeypot_internal_ip` | VM internal IP |
| `log_bucket` | GCS bucket for honeypot logs |
| `cloud_function` | Cloud Function name for alerts |

> **Note:** SSH to this VM is handled by Cowrie. Do NOT add your own SSH keys to this VM.

### 4. Destroy

```bash
terraform destroy
```

---

## Alert Severity Levels

| Level | Color | Examples |
|---|---|---|
| LOW | Blue | New connection, HTTP request |
| MEDIUM | Orange | Failed login, brute-force attempt, port scan |
| HIGH | Red | Successful login, file download/upload, malware delivery |

---

## Project Structure

```
honeypod/
├── docker/
│   ├── docker-compose.yml
│   ├── .env.example
│   ├── cowrie/
│   │   └── cowrie.cfg          # Cowrie configuration
│   ├── opencanary/
│   │   ├── Dockerfile
│   │   └── opencanary.conf     # OpenCanary service config
│   └── alerter/
│       ├── Dockerfile
│       ├── main.py             # Log watcher + alerter
│       └── requirements.txt
├── aws/
│   ├── main.tf                 # Provider + Terraform config
│   ├── network.tf              # VPC, subnet, security group
│   ├── compute.tf              # EC2 instance
│   ├── lambda.tf               # Lambda alerter function
│   ├── cloudwatch.tf           # Log groups and metric filters
│   ├── secrets.tf              # Secrets Manager for SendGrid key
│   ├── variables.tf
│   ├── outputs.tf
│   ├── startup.sh              # EC2 user data script
│   └── terraform.tfvars.example
└── gcp/
    ├── main.tf                 # Provider + Terraform config
    ├── network.tf              # VPC, firewall rules
    ├── compute.tf              # Compute Engine VM
    ├── function.tf             # Cloud Function alerter
    ├── logging.tf              # Cloud Logging sinks
    ├── pubsub.tf               # Pub/Sub for log events
    ├── secrets.tf              # Secret Manager for SendGrid key
    ├── variables.tf
    ├── outputs.tf
    ├── startup.sh              # VM startup script
    └── terraform.tfvars.example
```

---

## Documentation

Detailed reference docs are in the [`docs/`](docs/) directory:

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Data flow diagrams for all three deployments, network design, security hardening |
| [docs/events.md](docs/events.md) | Complete Cowrie and OpenCanary event catalogue with example JSON payloads |
| [docs/alerter.md](docs/alerter.md) | Alerter internals — log tailing, IP enrichment, email format, how to extend |

---

## Security Notes

- The honeypot security group/firewall allows inbound traffic on all monitored ports from `0.0.0.0/0` by design — this is what makes it discoverable to attackers.
- Outbound traffic is restricted to HTTPS only (port 443) to prevent the honeypot from being used as a jump host or for lateral movement.
- Never deploy on a network containing production systems or sensitive data.
- Rotate your SendGrid API key regularly and treat it as a secret.
