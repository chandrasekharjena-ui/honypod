import base64
import gzip
import json
import os
import socket
from typing import Any

import boto3  # type: ignore[import-untyped]
import requests  # type: ignore[import-untyped]
from sendgrid import SendGridAPIClient  # type: ignore[import-untyped]
from sendgrid.helpers.mail import Mail  # type: ignore[import-untyped]

ALERT_EMAIL  = os.environ["ALERT_EMAIL"]
FROM_EMAIL   = os.environ["FROM_EMAIL"]
SECRET_ARN   = os.environ["SENDGRID_SECRET_ARN"]
AWS_REGION   = os.environ.get("AWS_REGION_NAME", "us-east-1")

# Lazily loaded — avoids cold-start Secrets Manager call on every init
_sendgrid_key: str | None = None

def _get_sendgrid_key() -> str:
    global _sendgrid_key
    if _sendgrid_key is None:
        client = boto3.client("secretsmanager", region_name=AWS_REGION)
        _sendgrid_key = client.get_secret_value(SecretId=SECRET_ARN)["SecretString"]
    return _sendgrid_key


# ---------------------------------------------------------------------------
# Event catalogue: (label, color, severity 1-3)
# ---------------------------------------------------------------------------
EVENTS: dict[str, tuple[str, str, int]] = {
    "cowrie.session.connect":       ("New Connection",              "#2196F3", 1),
    "cowrie.login.failed":          ("Brute-Force Login Attempt",   "#FF9800", 2),
    "cowrie.login.success":         ("SUCCESSFUL LOGIN",            "#D32F2F", 3),
    "cowrie.command.input":         ("Command Executed",            "#7B1FA2", 2),
    "cowrie.session.file_download": ("Malware / File Download",     "#D32F2F", 3),
    "cowrie.session.file_upload":   ("File Upload Attempt",         "#D32F2F", 3),
}

PORT_SERVICES: dict[str, str] = {
    "21":   "FTP",
    "22":   "SSH",
    "23":   "Telnet",
    "25":   "SMTP",
    "80":   "HTTP",
    "443":  "HTTPS",
    "445":  "SMB / Windows File Sharing",
    "1433": "MSSQL",
    "3306": "MySQL",
    "3389": "RDP (Remote Desktop)",
    "5432": "PostgreSQL",
    "5900": "VNC",
    "8080": "HTTP Proxy / Alt-HTTP",
    "8443": "HTTPS Alt",
}


# ---------------------------------------------------------------------------
# Lambda entry point
# ---------------------------------------------------------------------------

def handler(event: dict[str, Any], context: Any) -> None:
    # CloudWatch Logs delivers gzip-compressed, base64-encoded data
    compressed = base64.b64decode(event["awslogs"]["data"])
    log_data: dict[str, Any] = json.loads(gzip.decompress(compressed))

    for log_event in log_data.get("logEvents", []):
        try:
            payload: dict[str, Any] = json.loads(log_event["message"])
        except (json.JSONDecodeError, KeyError):
            continue

        event_id: str = str(payload.get("eventid", ""))
        if event_id not in EVENTS:
            continue

        src_ip: str = str(payload.get("src_ip", "unknown"))
        enrichment = enrich_ip(src_ip)
        send_alert(event_id, payload, enrichment)


# ---------------------------------------------------------------------------
# IP Enrichment
# ---------------------------------------------------------------------------

def enrich_ip(ip: str) -> dict[str, Any]:
    data: dict[str, Any] = {
        "ip":           ip,
        "hostname":     "N/A",
        "country":      "N/A",
        "country_code": "",
        "region":       "N/A",
        "city":         "N/A",
        "isp":          "N/A",
        "org":          "N/A",
        "asn":          "N/A",
        "lat":          None,
        "lon":          None,
        "flags":        [],
    }

    try:
        data["hostname"] = socket.gethostbyaddr(ip)[0]
    except Exception:
        pass

    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={
                "fields": "status,country,countryCode,regionName,city,"
                          "lat,lon,isp,org,as,proxy,hosting,mobile"
            },
            timeout=5,
        )
        if resp.status_code == 200:
            geo: dict[str, Any] = resp.json()
            if geo.get("status") == "success":
                data.update({
                    "country":      str(geo.get("country",    "N/A")),
                    "country_code": str(geo.get("countryCode", "")),
                    "region":       str(geo.get("regionName", "N/A")),
                    "city":         str(geo.get("city",       "N/A")),
                    "isp":          str(geo.get("isp",        "N/A")),
                    "org":          str(geo.get("org",        "N/A")),
                    "asn":          str(geo.get("as",         "N/A")),
                    "lat":          geo.get("lat"),
                    "lon":          geo.get("lon"),
                })
                flags: list[str] = []
                if geo.get("proxy"):
                    flags.append("Proxy / VPN / Tor")
                if geo.get("hosting"):
                    flags.append("Hosting / Cloud / Datacenter")
                if geo.get("mobile"):
                    flags.append("Mobile Network")
                data["flags"] = flags
    except Exception:
        pass

    return data


# ---------------------------------------------------------------------------
# Attack type classification
# ---------------------------------------------------------------------------

def classify_attack(event_id: str, payload: dict[str, Any]) -> str:
    dst_port: str = str(payload.get("dst_port", ""))
    service: str  = PORT_SERVICES.get(dst_port, f"Port {dst_port}" if dst_port else "Unknown")

    if event_id == "cowrie.session.connect":
        return f"Reconnaissance / Port Scan -> {service}"
    if event_id == "cowrie.login.failed":
        return f"Brute-Force Credential Attack -> {service}"
    if event_id == "cowrie.login.success":
        return f"Successful Compromise -> {service}"
    if event_id == "cowrie.command.input":
        cmd: str = str(payload.get("input", "")).lower()
        if any(k in cmd for k in ("wget", "curl", "tftp", "ftp")):
            return "Malware Delivery (download command)"
        if any(k in cmd for k in ("chmod", "./", "bash", "sh ")):
            return "Post-Exploitation (execution attempt)"
        if any(k in cmd for k in ("cat /etc/passwd", "whoami", "id ", "uname")):
            return "Enumeration / Reconnaissance"
        return f"Interactive Command Execution -> {service}"
    if event_id in ("cowrie.session.file_download", "cowrie.session.file_upload"):
        return "Malware / Payload Transfer"
    return "Unknown"


# ---------------------------------------------------------------------------
# Email helpers
# ---------------------------------------------------------------------------

def _tr(label: str, value: str, mono: bool = False, highlight: bool = False) -> str:
    bg    = "#fff3f3" if highlight else "#fff"
    vfont = "font-family:monospace;" if mono else ""
    return (
        f"<tr style='background:{bg};border-bottom:1px solid #f0f0f0'>"
        f"<td style='padding:7px 16px 7px 0;font-weight:600;color:#666;"
        f"white-space:nowrap;vertical-align:top'>{label}</td>"
        f"<td style='padding:7px 0;{vfont}word-break:break-all'>{value}</td>"
        f"</tr>"
    )


# ---------------------------------------------------------------------------
# Send alert email
# ---------------------------------------------------------------------------

def send_alert(event_id: str, payload: dict[str, Any], e: dict[str, Any]) -> None:
    label, color, severity = EVENTS[event_id]
    ip:        str = str(e["ip"])
    timestamp: str = str(payload.get("timestamp", "N/A"))
    session:   str = str(payload.get("session",   "N/A"))
    dst_port:  str = str(payload.get("dst_port",  "N/A"))
    protocol:  str = str(payload.get("protocol",  "N/A"))
    attack:    str = classify_attack(event_id, payload)

    flags:        list[str] = list(e.get("flags") or [])
    flag_str:     str       = ", ".join(flags) if flags else "None detected"
    country_code: str       = str(e.get("country_code", ""))
    country:      str       = str(e.get("country", "N/A"))
    country_str:  str       = f"{country} ({country_code})" if country_code else country

    shodan_url  = f"https://www.shodan.io/host/{ip}"
    vt_url      = f"https://www.virustotal.com/gui/ip-address/{ip}"
    abusedb_url = f"https://www.abuseipdb.com/check/{ip}"

    lat = e.get("lat")
    lon = e.get("lon")
    map_url = ""
    if lat is not None and lon is not None:
        map_url = f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}&zoom=8"

    severity_label = "HIGH" if severity == 3 else "MEDIUM" if severity == 2 else "LOW"
    subject = f"[Honeypot | {severity_label}] {label} - {ip} ({country})"

    attacker_rows = (
        _tr("Source IP",      f"<b>{ip}</b>")
        + _tr("Hostname (rDNS)", str(e.get("hostname", "N/A")), mono=True)
        + _tr("Country",         country_str)
        + _tr("Region",          str(e.get("region", "N/A")))
        + _tr("City",            str(e.get("city",   "N/A")))
        + _tr("ISP",             str(e.get("isp",    "N/A")))
        + _tr("Organization",    str(e.get("org",    "N/A")))
        + _tr("ASN",             str(e.get("asn",    "N/A")), mono=True)
        + _tr("Flags",           flag_str, highlight=bool(flags))
    )

    if map_url:
        attacker_rows += _tr(
            "Map",
            f"<a href='{map_url}' style='color:#1565C0'>{lat}, {lon} - OpenStreetMap</a>"
        )

    attacker_rows += (
        _tr("Shodan",     f"<a href='{shodan_url}'    style='color:#1565C0'>{shodan_url}</a>")
        + _tr("VirusTotal", f"<a href='{vt_url}'      style='color:#1565C0'>{vt_url}</a>")
        + _tr("AbuseIPDB",  f"<a href='{abusedb_url}' style='color:#1565C0'>{abusedb_url}</a>")
    )

    event_rows = (
        _tr("Attack Type", f"<b>{attack}</b>", highlight=True)
        + _tr("Event ID",    event_id,   mono=True)
        + _tr("Timestamp",   timestamp)
        + _tr("Session ID",  session,    mono=True)
        + _tr("Protocol",    protocol)
        + _tr("Dest. Port",  dst_port)
    )

    if event_id in ("cowrie.login.failed", "cowrie.login.success"):
        event_rows += (
            _tr("Username", str(payload.get("username", "")), mono=True, highlight=True)
            + _tr("Password", str(payload.get("password", "")), mono=True, highlight=True)
        )
    if event_id == "cowrie.command.input":
        event_rows += _tr("Command", str(payload.get("input", "")), mono=True, highlight=True)
    if event_id in ("cowrie.session.file_download", "cowrie.session.file_upload"):
        event_rows += (
            _tr("URL",    str(payload.get("url",     "")),      mono=True, highlight=True)
            + _tr("Saved",  str(payload.get("outfile", "")),    mono=True)
            + _tr("SHA256", str(payload.get("shasum",  "N/A")), mono=True)
        )

    html = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:0;background:#f0f2f5;
             font-family:'Segoe UI',Arial,sans-serif">
<table width="100%" cellpadding="0" cellspacing="0">
<tr><td align="center" style="padding:32px 16px">
<table width="620" cellpadding="0" cellspacing="0"
       style="background:#fff;border-radius:8px;overflow:hidden;
              box-shadow:0 3px 12px rgba(0,0,0,.12)">

  <tr><td style="background:{color};height:5px"></td></tr>

  <tr>
    <td style="background:{color};padding:22px 28px">
      <div style="color:rgba(255,255,255,.8);font-size:11px;
                  text-transform:uppercase;letter-spacing:1px">
        AWS Honeypot - Severity {severity_label}
      </div>
      <div style="color:#fff;font-size:22px;font-weight:700;margin-top:4px">
        {label}
      </div>
    </td>
  </tr>

  <tr>
    <td style="background:#1a1a2e;color:#e0e0e0;
               padding:11px 28px;font-family:monospace;font-size:13px">
      &#9658;&nbsp;<b style="color:#fff">Attack:</b>&nbsp;{attack}
    </td>
  </tr>

  <tr>
    <td style="padding:22px 28px 0">
      <div style="font-size:12px;font-weight:700;color:#555;
                  text-transform:uppercase;letter-spacing:.5px;
                  border-bottom:2px solid {color};padding-bottom:5px;
                  margin-bottom:2px">Attacker Profile</div>
      <table cellpadding="0" cellspacing="0" width="100%">{attacker_rows}</table>
    </td>
  </tr>

  <tr>
    <td style="padding:22px 28px 0">
      <div style="font-size:12px;font-weight:700;color:#555;
                  text-transform:uppercase;letter-spacing:.5px;
                  border-bottom:2px solid {color};padding-bottom:5px;
                  margin-bottom:2px">Event Details</div>
      <table cellpadding="0" cellspacing="0" width="100%">{event_rows}</table>
    </td>
  </tr>

  <tr>
    <td style="padding:22px 28px">
      <div style="font-size:12px;font-weight:700;color:#555;
                  text-transform:uppercase;letter-spacing:.5px;
                  border-bottom:2px solid #ddd;padding-bottom:5px;
                  margin-bottom:10px">Raw Event Payload</div>
      <pre style="background:#1e1e2e;color:#cdd6f4;padding:16px;
                  border-radius:6px;font-size:12px;overflow:auto;
                  margin:0;line-height:1.6">{json.dumps(payload, indent=2)}</pre>
    </td>
  </tr>

  <tr>
    <td style="background:#f8f9fa;padding:13px 28px;
               font-size:11px;color:#aaa;border-top:1px solid #eee">
      AWS Honeypot - automated detection - do not reply
    </td>
  </tr>

</table>
</td></tr>
</table>
</body>
</html>"""

    message = Mail(  # type: ignore[misc]
        from_email=FROM_EMAIL,
        to_emails=ALERT_EMAIL,
        subject=subject,
        html_content=html,
    )
    SendGridAPIClient(_get_sendgrid_key()).send(message)  # type: ignore[misc]
