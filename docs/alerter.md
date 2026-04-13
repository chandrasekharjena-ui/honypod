# Alerter

The alerter is the brain of Honeypod. It watches honeypot log files in real time, enriches each attacker IP with geolocation and threat-intelligence data, classifies the attack, and dispatches a rich HTML email via SendGrid.

There are three implementations of the alerter, one per deployment target:

| Deployment | File | Trigger |
|---|---|---|
| Docker | `docker/alerter/main.py` | Daemon — runs `tail()` loops in two threads |
| AWS | `aws/functions/main.py` | Lambda — invoked by CloudWatch metric filter |
| GCP | `gcp/functions/main.py` | Cloud Function — invoked by Pub/Sub push |

All three share the same core logic: parse → enrich → classify → email.

---

## Docker Alerter

### How it works

The Docker alerter runs as a long-lived process inside a container. It spawns two daemon threads — one for Cowrie, one for OpenCanary — and each thread runs an infinite `tail()` loop.

```
main()
 ├── Thread: watch_cowrie()
 │     tail(COWRIE_LOG)
 │       → parse JSON
 │       → filter by eventid
 │       → enrich_ip(src_ip)
 │       → send_alert(...)
 │
 └── Thread: watch_opencanary()
       tail(OPENCANARY_LOG)
         → parse JSON
         → filter by logtype
         → enrich_ip(src_host)
         → send_alert(...)
```

### `tail(path)` — log file follower

```python
def tail(path: str):
    while not os.path.exists(path):
        time.sleep(2)          # wait for log file to be created
    with open(path) as f:
        f.seek(0, 2)           # jump to end — skip historical events
        while True:
            line = f.readline()
            if line:
                yield line.strip()
            else:
                time.sleep(0.5)
```

Key behaviour:
- Blocks until the file exists (handles the window between container start and first log write).
- Seeks to EOF on open — does **not** replay past events on restart.
- Yields one JSON line at a time with 500 ms polling when the file is idle.

### Environment variables

| Variable | Required | Description |
|---|---|---|
| `ALERT_EMAIL` | Yes | Destination address for alert emails |
| `FROM_EMAIL` | Yes | Sender address — must be verified in SendGrid |
| `SENDGRID_API_KEY` | Yes | SendGrid API key (`SG.xxx...`) |

Set these in `docker/.env` (copy from `docker/.env.example`).

---

## AWS Lambda Alerter

### How it works

CloudWatch Logs triggers the Lambda on every new log event matching the metric filter. The Lambda receives the log data gzip-compressed and base64-encoded.

```python
def handler(event, context):
    compressed = base64.b64decode(event["awslogs"]["data"])
    log_data   = json.loads(gzip.decompress(compressed))
    for log_event in log_data["logEvents"]:
        payload  = json.loads(log_event["message"])
        event_id = payload.get("eventid", "")
        if event_id not in EVENTS:
            continue
        enrichment = enrich_ip(payload["src_ip"])
        send_alert(event_id, payload, enrichment)
```

### SendGrid key retrieval

The Lambda lazily fetches the API key from Secrets Manager on first invocation and caches it for the lifetime of the execution environment:

```python
_sendgrid_key = None

def _get_sendgrid_key():
    global _sendgrid_key
    if _sendgrid_key is None:
        client = boto3.client("secretsmanager", ...)
        _sendgrid_key = client.get_secret_value(SecretId=SECRET_ARN)["SecretString"]
    return _sendgrid_key
```

### Environment variables (set by Terraform)

| Variable | Source | Description |
|---|---|---|
| `ALERT_EMAIL` | `terraform.tfvars` | Alert destination |
| `FROM_EMAIL` | `terraform.tfvars` | Verified sender |
| `SENDGRID_SECRET_ARN` | Terraform output | ARN of the Secrets Manager secret |
| `AWS_REGION_NAME` | Terraform | AWS region for Secrets Manager client |

---

## GCP Cloud Function Alerter

### How it works

Pub/Sub delivers a message containing the Cloud Logging entry. The function decodes it and processes the embedded Cowrie event.

```python
def handler(event, context):
    raw   = base64.b64decode(event["data"]).decode("utf-8")
    entry = json.loads(raw)
    # Cloud Logging wraps the original log line in jsonPayload or textPayload
    payload   = entry.get("jsonPayload") or json.loads(entry.get("textPayload", "{}"))
    event_id  = payload.get("eventid", "")
    if event_id not in EVENTS:
        return
    enrichment = enrich_ip(payload["src_ip"])
    send_alert(event_id, payload, enrichment)
```

### SendGrid key retrieval

The Cloud Function reads the key from Secret Manager at startup:

```python
from google.cloud import secretmanager
client  = secretmanager.SecretManagerServiceClient()
version = client.access_secret_version(request={"name": SECRET_RESOURCE_ID})
key     = version.payload.data.decode("utf-8")
```

---

## IP Enrichment

Every attacker IP is enriched before the alert email is sent. Enrichment is a best-effort operation — failures are silently swallowed so that a network error never prevents an alert.

### Step 1 — Reverse DNS

```python
data["hostname"] = socket.gethostbyaddr(ip)[0]
```

### Step 2 — ip-api.com geolocation

```
GET http://ip-api.com/json/<ip>?fields=status,country,countryCode,regionName,city,lat,lon,isp,org,as,proxy,hosting,mobile
```

Fields returned and how they are used:

| Field | Used as | Example |
|---|---|---|
| `country` | Country name | `United States` |
| `countryCode` | 2-letter ISO code | `US` |
| `regionName` | State/region | `California` |
| `city` | City | `San Jose` |
| `lat` / `lon` | OpenStreetMap link | `37.3382 / -121.8863` |
| `isp` | ISP name | `AS-CHOOPA` |
| `org` | Organisation | `Vultr Holdings LLC` |
| `as` | ASN | `AS20473 AS-CHOOPA` |
| `proxy` | Flag: Proxy / VPN / Tor | `true` / `false` |
| `hosting` | Flag: Hosting / Datacenter | `true` / `false` |
| `mobile` | Flag: Mobile network | `true` / `false` |

**Rate limits:** ip-api.com free tier allows 45 requests/minute from a single IP. The alerter does not implement rate-limiting or caching — if your honeypot attracts very high traffic you may hit this limit and some alerts will be sent without geolocation data.

---

## Alert Email

### Subject format

```
[Honeypot | <SEVERITY>] <Event Label> - <IP> (<Country>)
```

Examples:
- `[Honeypot | HIGH] SUCCESSFUL LOGIN - 203.0.113.42 (Russia)`
- `[Honeypot | MEDIUM] Brute-Force Login Attempt - 198.51.100.7 (China)`
- `[Honeypot | LOW] HTTP Request - 192.0.2.1 (United States)`

### Email sections

| Section | Contents |
|---|---|
| **Header banner** | Event label, severity badge, colour-coded by severity |
| **Attack summary bar** | Full attack classification string (dark background, monospace) |
| **Attacker Profile** | Source IP, rDNS hostname, country/region/city, ISP, org, ASN, threat flags, OpenStreetMap link, Shodan/VirusTotal/AbuseIPDB links |
| **Event Details** | Attack type, source (Cowrie/OpenCanary), timestamp, session ID, protocol, destination port; plus event-specific fields (username, password, command, URL, SHA256) |
| **Raw Event Payload** | Full JSON from the honeypot log — dark-themed code block |

### Highlight rows

Fields that indicate active compromise are highlighted in light red (`#fff3f3`):
- Threat flags (proxy, VPN, hosting)
- Attack type
- Username / password
- Command input
- Downloaded URL
- OpenCanary `logdata` fields

### Severity colour coding

| Severity | Header colour |
|---|---|
| LOW | Blue `#2196F3` |
| MEDIUM | Orange `#FF9800` |
| HIGH | Red `#D32F2F` |
| Command execution | Purple `#7B1FA2` |

---

## Extending the Alerter

### Add a new Cowrie event

In `docker/alerter/main.py` (and/or `aws/functions/main.py`, `gcp/functions/main.py`), add an entry to `COWRIE_EVENTS`:

```python
COWRIE_EVENTS["cowrie.session.closed"] = ("Session Closed", "#607D8B", 1)
```

The tuple is `(label, hex_color, severity_1_to_3)`.

### Add a new OpenCanary log type

Add an entry to `OPENCANARY_EVENTS` in `docker/alerter/main.py`:

```python
OPENCANARY_EVENTS[10001] = ("Redis Login Attempt", "#FF9800", 2)
```

### Change email recipient at runtime

Override `ALERT_EMAIL` in `docker/.env` or in the relevant Terraform variable. No code change needed.

### Add a new enrichment source

`enrich_ip()` returns a plain dict. Add a new key inside the `try/except` block after the ip-api call and then reference it in `send_alert()` via `_tr(...)`.
