#!/usr/bin/env python3
"""Entry point for VPNGate -> Usque batch filter, probe, export & import tool."""

import sys
from vpngate_usque.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:] if len(sys.argv) > 1 else ["--gui"]))
