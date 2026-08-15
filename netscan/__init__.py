"""
NetScan -- a lightweight, Nmap-style network scanner.

Capabilities:
    * Host discovery (ARP / ICMP / TCP ping sweep)
    * Port scanning (SYN half-open, with TCP-connect fallback)
    * Service and version detection (banner grabbing)
    * OS fingerprinting (TTL / window / open-port heuristics)

The package exposes two front-ends over one engine:
    * a command-line interface (``netscan.cli``)
    * a Tkinter dashboard      (``netscan.gui``)
"""

__version__ = "1.0.0"
