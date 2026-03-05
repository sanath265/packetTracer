# Packet Tracer (CLI)

CLI tool to parse `.pcap`/`.pcapng` captures, decode Ethernet/IP/TCP/UDP/ICMP, build 5‑tuple flows, and export summaries in text, JSON, and CSV.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

```bash
python3 -m packettracer path/to/capture.pcap
```

Optional: install an editable script entry point.

```bash
pip install -e .
packettracer path/to/capture.pcapng
```

## Example

```bash
python3 -m packettracer samples/http.pcap --top 10
```

## What It Does

- Decodes Ethernet, IPv4/IPv6, TCP/UDP/ICMP/ICMP6 packets.
- Groups packets into 5‑tuple flows: `src_ip, dst_ip, src_port, dst_port, protocol`.
- Computes top talkers, flow counts, and protocol breakdowns.
- Estimates RTT using TCP handshake timing and ACK timing.
- Detects TCP retransmissions and out‑of‑order segments.
- Exports summaries and records to JSON/CSV for analysis.

## Architecture At A Glance

- CLI parses args and builds filters (`packettracer/cli.py`).
- Capture parser detects pcap/pcapng and iterates packets (`packettracer/pcap.py`).
- Per‑packet decoding updates:
  - Global counters (packet/byte/protocol breakdowns).
  - Talkers (top source/destination hosts).
  - Flows (5‑tuple stats).
  - TCP stream state (retransmissions, out‑of‑order, RTT).
- Optional export records are assembled and written to JSON/CSV.

## Step‑By‑Step Logic

1. Open capture file and detect format (`pcap` vs `pcapng`).
2. Decode Ethernet → IP (IPv4/IPv6) → L4 (TCP/UDP/ICMP).
3. Apply filters (time, hosts, CIDRs, ports, protocol).
4. Update global counters and talker statistics.
5. Update 5‑tuple flow stats (packets, bytes, timing).
6. For TCP:
   - Track sequence progress per direction.
   - Seq behind expected → retransmission.
   - Seq ahead expected → out‑of‑order.
   - SYN → SYN‑ACK for handshake RTT.
   - Data → ACK timing for RTT samples.
7. Render summary to console and optionally export JSON/CSV.

## Filters

You can combine filters for time, ports, protocols, and hosts.

- `--time-start` / `--time-end` (epoch seconds or ISO8601)
- `--src-ip` / `--dst-ip` / `--host`
- `--src-cidr` / `--dst-cidr` / `--cidr`
- `--src-port` / `--dst-port` / `--port`
- `--protocol` (TCP/UDP/ICMP/ICMP6/OTHER or protocol number)

Example:

```bash
python3 -m packettracer samples/sample.pcap --protocol TCP --src-port 443 --time-start 1700000000
```

## Exports

```bash
python3 -m packettracer samples/sample.pcap \\
  --export-json reports/summary.json \\
  --export-csv reports/flows.csv \\
  --export-packets-csv reports/packets.csv
```

## Output Notes

- JSON contains `summary`, `flows`, and optionally `packets`.
- CSV exports include `flows.csv` and optional `packets.csv`.
- RTT values are reported in milliseconds when available.

## Limitations

- TCP analysis is best‑effort and assumes in‑order capture visibility.
- Retransmission/out‑of‑order detection is heuristic (sequence‑based).
- For huge captures, exporting per‑packet CSV can be large.

## File Map

- `packettracer/cli.py` CLI args, filters, exports.
- `packettracer/pcap.py` parsing, flow tracking, TCP analysis, renderers.
