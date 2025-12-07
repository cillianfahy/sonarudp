How to run:
GUI:
conda activate sonarudp
python /Users/cillian/3D-15/UDP/sonarudp.py
Headless, default multicast:
conda activate sonarudp
python /Users/cillian/3D-15/UDP/sonarudp.py --headless --out /Users/cillian/3D-15/UDP/out
Headless + simulator (loopback test):
conda activate sonarudp
python /Users/cillian/3D-15/UDP/sonarudp.py --headless --simulate --port 4747 --out /Users/cillian/3D-15/UDP/out
Notes:
Timestamping happens immediately after UDP receive, before CRC, decompression, and protobuf decode.
One .xyz and one .json sidecar are written per scan at 5 Hz.
Multicast defaults to 224.0.0.96:4747; set --iface to your local IP if needed; use --unicast for unicast mode.
The simulator sends valid RIP2 RangeImage packets over loopback to validate end-to-end flow.
Implemented:
UDP multicast/unicast join, early timestamp, CRC-32 verify, Snappy decompress
Dynamic protobuf decode of Packet→Any→RangeImage (embedded descriptor)
Vectorized NumPy XYZ conversion with precomputed angle grids
Per-scan .xyz and JSON sidecar with durations/stats
Tkinter GUI controls and live status, plus headless mode
Optional simulator for loopback testing
Latency estimate:
Processing latency typically 4–15 ms per scan; actual per-scan durations recorded in the sidecar under durations_ns.