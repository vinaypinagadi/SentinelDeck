from __future__ import annotations

import datetime as dt
import os
import re
import socket
import ssl
import stat
import subprocess
from pathlib import Path
from typing import Any

import httpx
import psutil
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(title="SentinelDeck Security Agent", version="1.0.0")

_DEFAULT_CORS_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]
_EXTRA_CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv("CORS_ALLOWED_ORIGINS", "").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=[*_DEFAULT_CORS_ORIGINS, *_EXTRA_CORS_ORIGINS],
    allow_credentials=False,
    allow_methods=["GET"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": "1.0.0"}


@app.get("/api/permissions")
def audit_permissions(path: str = Query(default=".")) -> dict[str, Any]:
    target = Path(path).expanduser().resolve()
    if not target.exists():
        raise HTTPException(status_code=404, detail=f"Path not found: {target}")

    items: list[dict[str, str]] = []
    candidates = [target]
    if target.is_dir():
        try:
            candidates.extend(sorted(target.iterdir())[:100])
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=f"Permission denied: {exc}")

    for entry in candidates:
        try:
            st = entry.lstat()
            mode_str = stat.filemode(st.st_mode)
            world_writable = bool(st.st_mode & stat.S_IWOTH)
            sensitive_name = bool(re.search(r"\.env|secret|key|pem|shadow", entry.name, re.I))

            if world_writable:
                risk = "critical" if sensitive_name else "high"
                issue = "World-writable (o+w) mode permits local tampering"
                remediation = f"chmod o-w {entry}"
            elif sensitive_name and bool(st.st_mode & (stat.S_IRGRP | stat.S_IROTH)):
                risk = "medium"
                issue = "Readable by group/others on sensitive file"
                remediation = f"chmod 600 {entry}"
            else:
                risk = "info"
                issue = "Least-privilege permissions"
                remediation = "No action required"

            items.append(
                {
                    "path": str(entry.name or entry),
                    "mode": mode_str,
                    "owner": f"uid:{st.st_uid}/gid:{st.st_gid}",
                    "risk": risk,
                    "issue": issue,
                    "remediation": remediation,
                }
            )
        except OSError as exc:
            items.append(
                {
                    "path": str(entry),
                    "mode": "unknown",
                    "owner": "unknown",
                    "risk": "low",
                    "issue": f"Stat failed: {exc}",
                    "remediation": "Inspect with elevated privileges",
                }
            )
    return {"path": str(target), "items": items}


@app.get("/api/tls")
def inspect_tls(host: str = Query(..., min_length=1)) -> dict[str, Any]:
    hostname = host.strip()
    port = 443
    if ":" in hostname:
        parts = hostname.rsplit(":", 1)
        hostname = parts[0]
        try:
            port = int(parts[1])
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid port number.")

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                cipher = ssock.cipher()
                protocol = ssock.version() or "Unknown"
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"TLS connection failed for {hostname}:{port} — {exc}")

    def flatten_name(tuples: Any) -> str:
        parts: list[str] = []
        for rdn in tuples or []:
            for k, v in rdn:
                parts.append(f"{k}={v}")
        return ", ".join(parts) or "Unknown"

    sans = [val for typ, val in cert.get("subjectAltName", []) if typ == "DNS"]
    not_before = str(cert.get("notBefore", "Unknown"))
    not_after = str(cert.get("notAfter", "Unknown"))

    days_remaining: int | None = None
    if not_after != "Unknown":
        try:
            exp_dt = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
            days_remaining = int((exp_dt - dt.datetime.now(dt.timezone.utc)).days)
        except ValueError:
            days_remaining = None

    return {
        "host": hostname,
        "subject": flatten_name(cert.get("subject")),
        "issuer": flatten_name(cert.get("issuer")),
        "sans": sans,
        "protocol": protocol,
        "cipher": cipher[0] if cipher else "Unknown",
        "notBefore": not_before,
        "notAfter": not_after,
        "daysRemaining": days_remaining,
    }


@app.get("/api/headers")
def audit_http_headers(url: str = Query(..., min_length=4)) -> dict[str, Any]:
    target = url.strip()
    if not re.match(r"^https?://", target, re.I):
        target = f"https://{target}"
    try:
        with httpx.Client(timeout=6.0, follow_redirects=True) as client:
            resp = client.head(target)
            if resp.status_code == 405:
                resp = client.get(target)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"HTTP fetch failed: {exc}")

    headers_dict = {k.lower(): v for k, v in resp.headers.items()}
    return {"url": str(resp.url), "statusCode": resp.status_code, "headers": headers_dict}


def _whois_socket_query(server: str, query: str) -> str:
    with socket.create_connection((server, 43), timeout=5.0) as sock:
        sock.sendall(f"{query}\r\n".encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


@app.get("/api/whois")
def whois_lookup(domain: str = Query(..., min_length=3)) -> dict[str, Any]:
    clean = domain.strip().lower()
    try:
        iana_raw = _whois_socket_query("whois.iana.org", clean)
        refer_match = re.search(r"refer:\s*(\S+)", iana_raw, re.I)
        whois_server = refer_match.group(1) if refer_match else "whois.verisign-grs.com"
        raw = _whois_socket_query(whois_server, clean)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"WHOIS query failed: {exc}")

    reg_match = re.search(r"Registrar:\s*(.+)", raw, re.I)
    cre_match = re.search(r"Creation Date:\s*(.+)", raw, re.I)
    exp_match = re.search(r"(?:Registry Expiry Date|Expir(?:y|ation) Date):\s*(.+)", raw, re.I)

    expiry_str = exp_match.group(1).strip() if exp_match else "Unknown"
    days_remaining: int | None = None
    if expiry_str != "Unknown":
        try:
            iso_clean = expiry_str.replace("Z", "+00:00")
            exp_dt = dt.datetime.fromisoformat(iso_clean)
            if exp_dt.tzinfo is None:
                exp_dt = exp_dt.replace(tzinfo=dt.timezone.utc)
            days_remaining = int((exp_dt - dt.datetime.now(dt.timezone.utc)).days)
        except ValueError:
            days_remaining = None

    return {
        "domain": clean,
        "registrar": reg_match.group(1).strip() if reg_match else "Unknown",
        "creationDate": cre_match.group(1).strip() if cre_match else "Unknown",
        "expiryDate": expiry_str,
        "daysRemaining": days_remaining,
    }


@app.get("/api/ports")
def list_local_ports() -> dict[str, Any]:
    ports: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    try:
        conns = psutil.net_connections(kind="inet")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to enumerate sockets: {exc}")

    for c in conns:
        if c.type == socket.SOCK_STREAM and c.status != psutil.CONN_LISTEN:
            continue
        if not c.laddr:
            continue
        proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
        key = (proto, c.laddr.ip, c.laddr.port)
        if key in seen:
            continue
        seen.add(key)

        proc_name = "system"
        if c.pid:
            try:
                proc_name = psutil.Process(c.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = "restricted"

        ports.append(
            {
                "proto": proto,
                "bindAddress": c.laddr.ip,
                "port": c.laddr.port,
                "pid": c.pid or 0,
                "process": proc_name,
            }
        )

    ports.sort(key=lambda x: x["port"])
    return {"ports": ports}


@app.get("/api/network")
def scan_lan_arp() -> dict[str, Any]:
    cmd = ["arp", "-a"]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, timeout=5, text=True)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"ARP discovery failed: {exc}")

    devices: list[dict[str, str]] = []
    seen_ips: set[str] = set()
    for line in out.splitlines():
        ip_m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        mac_m = re.search(r"\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b", line)
        if not ip_m or not mac_m:
            continue
        ip = ip_m.group(1)
        if ip.endswith(".255") or ip.startswith("224.") or ip == "255.255.255.255":
            continue
        if ip in seen_ips:
            continue
        seen_ips.add(ip)
        mac = mac_m.group(1).lower().replace("-", ":")
        devices.append({"ip": ip, "mac": mac, "hostname": "lan-neighbor"})

    return {"devices": devices}
