### Install and Run – Sonar UDP to XYZ

This document shows how to set up a fresh system to run the single-script receiver with GUI and headless modes. It creates one `.xyz` and one `.json` sidecar per scan and a new mission folder each session.

### 1) Prerequisites
- macOS, Linux, or Windows (WSL recommended on Windows for multicast)
- Git
- Miniconda/Conda (recommended)
  - Download Miniconda: https://docs.conda.io/en/latest/miniconda.html

Network notes:
- Default multicast from the Sonar is `224.0.0.96:4747`. Ensure your NIC and firewall allow UDP multicast.
- If the sonar is configured for unicast, you can run this in unicast mode.

### 2) Clone the repository
```bash
git clone https://github.com/cillianfahy/sonarudp.git
cd sonarudp
```

### 3) Create the conda environment
```bash
conda create -n sonarudp python=3.11 -y
conda activate sonarudp
```

### 4) Install dependencies
```bash
conda install -c conda-forge protobuf python-snappy numpy tk -y
```

### 5) Run (GUI)
```bash
python sonarudp.py
```
- Press Start to begin a session. A new mission folder named like `mission_YYYYmmddTHHMMSSZ` is created under your selected output directory.
- Each scan writes `<timestamp>_seq<id>.xyz` and a matching `<timestamp>_seq<id>.json` with timing and metadata.

### 6) Run (Headless)
```bash
# Default multicast; outputs under ./out/<mission_...>
python sonarudp.py --headless --out ./out

# Specific interface for multicast
python sonarudp.py --headless --out ./out --iface 192.168.1.20

# Unicast (specify sonar sender host)
python sonarudp.py --headless --out ./out --unicast 192.168.1.50 --port 4747

# Local loopback simulator @ 5 Hz (for testing)
python sonarudp.py --headless --out ./out --simulate
```

### 7) File output
- Per session (Start): new mission folder created under `--out` (default `./out`).
- Per scan (5 Hz low-frequency mode):
  - `.xyz`: ASCII lines `x y z` (meters)
  - `.json`: sidecar with receive timestamp, sequence id, counts, and per-stage durations in nanoseconds
- A rotating log `sonarudp.log` is written inside each mission folder.

### 8) Sonar configuration
- Ensure the Sonar is sending RIP2 packets.
- Multicast: `224.0.0.96:4747`. If multiple NICs exist, pass your local NIC IP via `--iface` (or set it in the GUI).
- Unicast: configure the Sonar to send to your machine’s IP and run with `--unicast <sonar-ip> --port 4747`.

### 9) Troubleshooting
- No data received on multicast:
  - Check firewall rules and that your NIC is on the same subnet as the sonar.
  - Provide the correct local interface IP using `--iface`.
  - Some Wi‑Fi networks block multicast; prefer wired Ethernet.
- Protobuf errors:
  - The script uses the default protobuf descriptor pool with well‑known types and has been validated with protobuf 6.x in conda-forge.
  - If you changed environments, reinstall: `conda install -c conda-forge protobuf python-snappy numpy tk -y`
- Permission errors writing output:
  - Ensure `--out` is writable; the program creates mission subfolders automatically.

### 10) Example: background run
```bash
nohup python sonarudp.py --headless --out /path/to/out --iface 192.168.1.20 >/tmp/sonarudp.out 2>&1 &
```

### 11) Uninstall
```bash
conda deactivate
conda remove -n sonarudp --all -y
```
Then delete the cloned `sonarudp` folder if desired.


