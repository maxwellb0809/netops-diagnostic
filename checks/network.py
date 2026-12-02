import platform
import re
import socket
import ssl
import subprocess
import time
from datetime import datetime, timezone


def check_icmp(host, count=3, timeout_ms=1500):
    system_name = platform.system().lower()
    if system_name == "windows":
        cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), host]
    else:
        timeout_sec = max(1, round(timeout_ms / 1000))
        cmd = ["ping", "-c", str(count), "-W", str(timeout_sec), host]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        output = proc.stdout or ""

        loss_pct = 100.0
        if system_name == "windows":
            match_loss = re.search(r"\((\d+)%\s*(?:perdidos|loss)\)", output, re.IGNORECASE)
            if match_loss:
                loss_pct = float(match_loss.group(1))
            avg_matches = re.findall(r"(?:Media|Average)\s*=\s*(\d+)\s*ms", output, re.IGNORECASE)
            avg_ms = float(avg_matches[-1]) if avg_matches else None
        else:
            match_loss = re.search(r"(\d+(?:\.\d+)?)%\s*packet loss", output, re.IGNORECASE)
            if match_loss:
                loss_pct = float(match_loss.group(1))
            match_rtt = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+", output)
            avg_ms = float(match_rtt.group(1)) if match_rtt else None

        reachable = loss_pct < 100.0
        return {
            "reachable": reachable,
            "packet_loss_pct": loss_pct,
            "avg_rtt_ms": avg_ms,
        }
    except Exception as e:
        return {
            "reachable": False,
            "packet_loss_pct": 100.0,
            "avg_rtt_ms": None,
            "error": str(e),
        }


def check_dns(host):
    start = time.perf_counter()
    try:
        ips = sorted({info[4][0] for info in socket.getaddrinfo(host, None)})
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "resolved": True,
            "ips": ips,
            "lookup_ms": elapsed_ms,
        }
    except socket.gaierror as e:
        return {
            "resolved": False,
            "ips": [],
            "lookup_ms": None,
            "error": str(e),
        }


def check_tcp_ports(host, ports=(22, 80, 443, 3306), timeout=2.0):
    results = {}
    for port in ports:
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                latency_ms = round((time.perf_counter() - start) * 1000, 2)
                results[port] = {"open": True, "latency_ms": latency_ms}
        except (socket.timeout, ConnectionRefusedError, OSError):
            results[port] = {"open": False, "latency_ms": None}
    return results


def check_ssl_expiry(host, port=443, warn_days=15, timeout=3.0):
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter")
                if not not_after:
                    return {"valid": False, "expiring_soon": True, "error": "Sin fecha de expiración"}
                exp_date = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (exp_date - datetime.now(timezone.utc)).days
                return {
                    "valid": days_left > 0,
                    "expiring_soon": days_left <= warn_days,
                    "expires_on": exp_date.strftime("%Y-%m-%d"),
                    "days_remaining": days_left,
                }
    except Exception as e:
        return {
            "valid": False,
            "expiring_soon": True,
            "error": str(e),
        }