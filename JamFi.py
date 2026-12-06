#!/usr/bin/env python3
"""Backward-compatible launcher for JamFi 2.0.

`sudo python3 JamFi.py` starts the guided wizard; all subcommands work too:
  python3 JamFi.py --mock scan --clients
  sudo python3 JamFi.py check
  sudo python3 JamFi.py audit -i wlan0 --allow-bssid AA:BB:CC:DD:EE:FF --report html
"""

from jamfi.cli import main

if __name__ == "__main__":
    main()
