"""Live endpoint and basic network diagnostics collector."""

from __future__ import annotations

import os
import platform
import shutil
import socket
from pathlib import Path
from typing import Any


def collect_endpoint_diagnostics(probe_host: str = "localhost", probe_port: int = 80) -> dict[str, Any]:
    """Collect local OS, disk, DNS, and socket diagnostics safely without root privileges."""
    hostname = socket.gethostname()
    os_platform = f"{platform.system()} {platform.release()} ({platform.machine()})"
    disk = shutil.disk_usage(Path.home())
    disk_total_gb = round(disk.total / (1024**3), 1)
    disk_free_gb = round(disk.free / (1024**3), 1)
    disk_used_pct = round(((disk.total - disk.free) / disk.total) * 100, 1) if disk.total else 0.0

    dns_ok = False
    resolved_ip = "unresolved"
    try:
        resolved_ip = socket.gethostbyname(probe_host)
        dns_ok = True
    except OSError:
        dns_ok = False

    load_avg = "n/a"
    if hasattr(os, "getloadavg"):
        try:
            one, five, fifteen = os.getloadavg()
            load_avg = f"{one:.2f}, {five:.2f}, {fifteen:.2f}"
        except OSError:
            load_avg = "n/a"

    status = "healthy"
    if disk_used_pct >= 90.0:
        status = "warning"
    if not dns_ok:
        status = "warning"

    return {
        "asset_id": f"AST-LOC-{hostname[:8].upper()}",
        "hostname": hostname,
        "os_platform": os_platform,
        "cpu_cores": os.cpu_count() or 1,
        "load_avg": load_avg,
        "disk_total_gb": disk_total_gb,
        "disk_free_gb": disk_free_gb,
        "disk_used_pct": disk_used_pct,
        "dns_probe_host": probe_host,
        "dns_resolved_ip": resolved_ip,
        "dns_ok": dns_ok,
        "status": status,
    }
