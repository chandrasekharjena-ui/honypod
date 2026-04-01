"""
Honeypot alerter — watches Cowrie + OpenCanary log files,
enriches attacker IPs, and sends email via SendGrid.
"""
import json
import os
import socket
import threading
import time
from typing import Any

import requests  # type: ignore[import-untyped]
from sendgrid import SendGridAPIClient  # type: ignore[import-untyped]
from sendgrid.helpers.mail import Mail  # type: ignore[import-untyped]

ALERT_EMAIL      = os.environ["ALERT_EMAIL"]
FROM_EMAIL       = os.environ["FROM_EMAIL"]
SENDGRID_API_KEY = os.environ["SENDGRID_API_KEY"]

COWRIE_LOG     = "/logs/cowrie/cowrie.json"
OPENCANARY_LOG = "/logs/opencanary/opencanary.log"

# ---------------------------------------------------------------------------
# Cowrie event catalogue
# ---------------------------------------------------------------------------
COWRIE_EVENTS: dict[str, tuple[str, str, int]] = {
    "cowrie.session.connect":       ("New Connection",              "#2196F3", 1),
    "cowrie.login.failed":          ("Brute-Force Login Attempt",   "#FF9800", 2),
    "cowrie.login.success":         ("SUCCESSFUL LOGIN",            "#D32F2F", 3),
    "cowrie.command.input":         ("Command Executed",            "#7B1FA2", 2),
    "cowrie.session.file_download": ("Malware / File Download",     "#D32F2F", 3),
    "cowrie.session.file_upload":   ("File Upload Attempt",         "#D32F2F", 3),
}

# ---------------------------------------------------------------------------
# OpenCanary log-type catalogue
# https://opencanary.readthedocs.io/en/latest/starting/configuration.html
# ---------------------------------------------------------------------------
OPENCANARY_EVENTS: dict[int, tuple[str, str, int]] = {
    1000: ("SSH Login Attempt",     "#FF9800", 2),
    2000: ("FTP Login Attempt",     "#FF9800", 2),
    3000: ("HTTP Request",          "#2196F3", 1),
    3001: ("HTTP Login Attempt",    "#FF9800", 2),
    4000: ("MySQL Login Attempt",   "#FF9800", 2),
    5000: ("MSSQL Login Attempt",   "#FF9800", 2),
    6001: ("Telnet Login Attempt",  "#FF9800", 2),
    7001: ("HTTP Proxy Request",    "#2196F3", 1),
    8001: ("RDP Login Attempt",     "#FF9800", 2),
    9001: ("VNC Login Attempt",     "#FF9800", 2),
    1300: ("Port Scan Detected",    "#F44336", 3),
}

PORT_SERVICES: dict[str, str] = {
    "21":   "FTP",   "22":   "SSH",    "23": "Telnet",
    "25":   "SMTP",  "80":   "HTTP",   "443": "HTTPS",
    "445":  "SMB",   "1433": "MSSQL",  "3306": "MySQL",
    "3389": "RDP",   "5432": "PostgreSQL", "5900": "VNC",
    "8080": "HTTP Alt", "8443": "HTTPS Alt",
}


# ---------------------------------------------------------------------------
# Log file tail (generator)
# ---------------------------------------------------------------------------

def tail(path: str):
    """Yield new lines appended to a file, waiting for it to appear first."""
    print(f"[alerter] waiting for {path}...")
    while not os.path.exists(path):
        time.sleep(2)
    print(f"[alerter] tailing {path}")
    with open(path) as f:
        f.seek(0, 2)  # start at end — ignore old events
        while True:
            line = f.readline()
            if line:
                yield line.strip()
            else:
                time.sleep(0.5)


# ---------------------------------------------------------------------------
# IP enrichment
# ---------------------------------------------------------------------------

def enrich_ip(ip: str) -> dict[str, Any]:
    data: dict[str, Any] = {
        "ip": ip, "hostname": "N/A", "country": "N/A", "country_code": "",
        "region": "N/A", "city": "N/A", "isp": "N/A", "org": "N/A",
        "asn": "N/A", "lat": None, "lon": None, "flags": [],
    }
    try:
        data["hostname"] = socket.gethostbyaddr(ip)[0]
    except Exception:
        pass
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,countryCode,regionName,city,"
                               "lat,lon,isp,org,as,proxy,hosting,mobile"},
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
                if geo.get("proxy"):   flags.append("Proxy / VPN / Tor")
                if geo.get("hosting"): flags.append("Hosting / Datacenter")
                if geo.get("mobile"):  flags.append("Mobile Network")
                data["flags"] = flags
    except Exception:
        pass
    return data


# ---------------------------------------------------------------------------
# Attack classification
# ---------------------------------------------------------------------------

def classify_attack(source: str, event_id: str, payload: dict[str, Any]) -> str:
    dst_port: str = str(payload.get("dst_port", ""))
    service: str  = PORT_SERVICES.get(dst_port, f"Port {dst_port}" if dst_port else "Unknown")

    if source == "cowrie":
        if event_id == "cowrie.session.connect":
            return f"Reconnaissance -> {service}"
        if event_id == "cowrie.login.failed":
            return f"Brute-Force Credential Attack -> {service}"
        if event_id == "cowrie.login.success":
            return f"Successful Compromise -> {service}"
        if event_id == "cowrie.command.input":
            cmd = str(payload.get("input", "")).lower()
            if any(k in cmd for k in ("wget", "curl", "tftp", "ftp")):
                return "Malware Delivery (download command)"
            if any(k in cmd for k in ("chmod", "./", "bash", "sh ")):
                return "Post-Exploitation (execution attempt)"
            if any(k in cmd for k in ("cat /etc/passwd", "whoami", "id ", "uname")):
                return "Enumeration / Reconnaissance"
            return f"Interactive Command Execution -> {service}"
        if event_id in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            return "Malware / Payload Transfer"

    if source == "opencanary":
        logtype = int(payload.get("logtype", 0))
        if logtype == 1300:
            return "Port Scan / Network Sweep"
        if logtype in (1000, 2000, 4000, 5000, 6001, 8001, 9001):
            return f"Brute-Force / Credential Attack -> {service}"
        if logtype in (3000, 3001, 7001):
            return f"Web Probe / HTTP Attack -> {service}"

    return "Unknown"


# ---------------------------------------------------------------------------
# Email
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


def send_alert(
    source: str,
    label: str,
    color: str,
    severity: int,
    payload: dict[str, Any],
    e: dict[str, Any],
) -> None:
    ip:        str = str(e["ip"])
    attack:    str = classify_attack(source, str(payload.get("eventid", "")), payload)
    timestamp: str = str(payload.get("timestamp", payload.get("local_time", "N/A")))
    session:   str = str(payload.get("session",  payload.get("id", "N/A")))
    dst_port:  str = str(payload.get("dst_port", "N/A"))
    protocol:  str = str(payload.get("protocol", "tcp"))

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
    map_url = (
        f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}&zoom=8"
        if lat is not None and lon is not None else ""
    )

    severity_label = "HIGH" if severity == 3 else "MEDIUM" if severity == 2 else "LOW"
    source_badge   = "Cowrie" if source == "cowrie" else "OpenCanary"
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
            "Map", f"<a href='{map_url}' style='color:#1565C0'>{lat}, {lon} - OpenStreetMap</a>"
        )
    attacker_rows += (
        _tr("Shodan",     f"<a href='{shodan_url}'    style='color:#1565C0'>{shodan_url}</a>")
        + _tr("VirusTotal", f"<a href='{vt_url}'      style='color:#1565C0'>{vt_url}</a>")
        + _tr("AbuseIPDB",  f"<a href='{abusedb_url}' style='color:#1565C0'>{abusedb_url}</a>")
    )

    event_rows = (
        _tr("Attack Type", f"<b>{attack}</b>", highlight=True)
        + _tr("Source",      source_badge)
        + _tr("Timestamp",   timestamp)
        + _tr("Session ID",  session,   mono=True)
        + _tr("Protocol",    protocol)
        + _tr("Dest. Port",  dst_port)
    )

    # Cowrie-specific extra fields
    if payload.get("username"):
        event_rows += _tr("Username", str(payload["username"]), mono=True, highlight=True)
    if payload.get("password"):
        event_rows += _tr("Password", str(payload["password"]), mono=True, highlight=True)
    if payload.get("input"):
        event_rows += _tr("Command",  str(payload["input"]),    mono=True, highlight=True)
    if payload.get("url"):
        event_rows += _tr("URL",      str(payload["url"]),      mono=True, highlight=True)
    if payload.get("shasum"):
        event_rows += _tr("SHA256",   str(payload["shasum"]),   mono=True)

    # OpenCanary-specific
    if payload.get("logdata"):
        logdata = payload["logdata"]
        if isinstance(logdata, dict):
            for k, v in logdata.items():
                event_rows += _tr(str(k).capitalize(), str(v), mono=True, highlight=True)

    html = f"""<!DOCTYPE html>
<html>
<body style="margin:0;padding:0;background:#f0f2f5;font-family:'Segoe UI',Arial,sans-serif">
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
        Docker Honeypot [{source_badge}] - Severity {severity_label}
      </div>
      <div style="color:#fff;font-size:22px;font-weight:700;margin-top:4px">{label}</div>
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
      <div style="font-size:12px;font-weight:700;color:#555;text-transform:uppercase;
                  letter-spacing:.5px;border-bottom:2px solid {color};
                  padding-bottom:5px;margin-bottom:2px">Attacker Profile</div>
      <table cellpadding="0" cellspacing="0" width="100%">{attacker_rows}</table>
    </td>
  </tr>

  <tr>
    <td style="padding:22px 28px 0">
      <div style="font-size:12px;font-weight:700;color:#555;text-transform:uppercase;
                  letter-spacing:.5px;border-bottom:2px solid {color};
                  padding-bottom:5px;margin-bottom:2px">Event Details</div>
      <table cellpadding="0" cellspacing="0" width="100%">{event_rows}</table>
    </td>
  </tr>

  <tr>
    <td style="padding:22px 28px">
      <div style="font-size:12px;font-weight:700;color:#555;text-transform:uppercase;
                  letter-spacing:.5px;border-bottom:2px solid #ddd;
                  padding-bottom:5px;margin-bottom:10px">Raw Event Payload</div>
      <pre style="background:#1e1e2e;color:#cdd6f4;padding:16px;border-radius:6px;
                  font-size:12px;overflow:auto;margin:0;line-height:1.6">{json.dumps(payload, indent=2)}</pre>
    </td>
  </tr>

  <tr>
    <td style="background:#f8f9fa;padding:13px 28px;font-size:11px;
               color:#aaa;border-top:1px solid #eee">
      Docker Honeypot - automated detection - do not reply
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
    try:
        SendGridAPIClient(SENDGRID_API_KEY).send(message)  # type: ignore[misc]
        print(f"[alerter] email sent: {subject}")
    except Exception as exc:
        print(f"[alerter] email failed: {exc}")


# ---------------------------------------------------------------------------
# Log watchers
# ---------------------------------------------------------------------------

def watch_cowrie() -> None:
    for raw in tail(COWRIE_LOG):
        try:
            payload: dict[str, Any] = json.loads(raw)
        except json.JSONDecodeError:
            continue

        event_id: str = str(payload.get("eventid", ""))
        if event_id not in COWRIE_EVENTS:
            continue

        label, color, severity = COWRIE_EVENTS[event_id]
        src_ip: str = str(payload.get("src_ip", "unknown"))
        enrichment = enrich_ip(src_ip)
        send_alert("cowrie", label, color, severity, payload, enrichment)


def watch_opencanary() -> None:
    for raw in tail(OPENCANARY_LOG):
        try:
            payload: dict[str, Any] = json.loads(raw)
        except json.JSONDecodeError:
            continue

        logtype: int = int(payload.get("logtype", -1))
        if logtype not in OPENCANARY_EVENTS:
            continue

        label, color, severity = OPENCANARY_EVENTS[logtype]
        src_ip: str = str(payload.get("src_host", "unknown"))
        enrichment = enrich_ip(src_ip)

        # Normalise OpenCanary field names so classify_attack / email can read them
        payload.setdefault("dst_port", payload.get("dst_port", ""))
        payload.setdefault("protocol", "tcp")

        send_alert("opencanary", label, color, severity, payload, enrichment)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("[alerter] starting honeypot alerter...")

    t1 = threading.Thread(target=watch_cowrie,    daemon=True, name="cowrie-watcher")
    t2 = threading.Thread(target=watch_opencanary, daemon=True, name="opencanary-watcher")

    t1.start()
    t2.start()

    # Keep main thread alive
    t1.join()
    t2.join()
