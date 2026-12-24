#!/usr/bin/env python3
"""Direct no-console GUI launcher for VPNGate -> Usque tool (double-click on Windows)."""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from vpngate_usque.gui import launch_gui

if __name__ == "__main__":
    launch_gui()
