"""
core subpackage: the scanning engine.

The high-level :func:`run_scan` function orchestrates the four required
capabilities -- host discovery, port scanning, service/version detection and OS
fingerprinting -- and returns a :class:`~netscan.utils.output.ScanResult`. Both
the CLI and the GUI call this single function.
"""

from __future__ import annotations

from typing import Callable, List, Optional

from ..utils.logger import get_logger
from ..utils.output import HostResult, ScanResult
from . import discovery, fingerprint, portscan, services

log = get_logger("core")

# Callback signature: (stage_name, done, total) for progress reporting.
StageCallback = Optional[Callable[[str, int, int], None]]


def run_scan(target: str,
             ports: Optional[List[int]] = None,
             do_discovery: bool = True,
             do_ports: bool = True,
             do_services: bool = True,
             do_os: bool = True,
             method: str = "auto",
             timeout: float = 2.0,
             on_stage: StageCallback = None) -> ScanResult:
    """Run a full scan of ``target`` and return the assembled results.

    Any of the four capability flags can be disabled to run a subset (the CLI
    exposes these as ``-sn``, ``-sS/-sT``, ``-sV`` and ``-O``).
    """
    result = ScanResult()

    # --- Stage 1: host discovery ---
    if do_discovery:
        if on_stage:
            on_stage("discovery", 0, 1)
        hosts = discovery.ping_sweep(target, timeout=timeout)
        result.hosts = hosts
        if on_stage:
            on_stage("discovery", 1, 1)
    else:
        # Discovery skipped: assume every expanded target is up.
        result.hosts = [HostResult(ip=ip, is_up=True)
                        for ip in discovery.expand_targets(target)]

    live_hosts = [h for h in result.hosts if h.is_up]
    if not do_ports:
        return result

    # --- Stages 2-4: per live host ---
    for host in live_hosts:
        if on_stage:
            on_stage(f"scanning {host.ip}", 0, 1)

        def _progress(done: int, total: int, _h=host) -> None:
            if on_stage:
                on_stage(f"scanning {_h.ip}", done, total)

        host.ports = portscan.scan_ports(
            host.ip, ports=ports, method=method,
            timeout=timeout, progress=_progress,
        )
        open_ports = host.open_ports()

        if do_services and open_ports:
            services.detect_services(host.ip, open_ports, timeout=timeout)

        if do_os:
            guess, confidence = fingerprint.fingerprint_os(
                host.ip, open_ports, timeout=timeout)
            host.os_guess = guess
            host.os_confidence = confidence

    return result
