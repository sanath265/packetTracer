import argparse
from datetime import datetime
import ipaddress
import json

from .pcap import (
    FilterSpec,
    analyze_pcap,
    flows_to_records,
    packets_to_records,
    render_text,
    summary_dict,
)


def _parse_time(value: str) -> float:
    value = value.strip()
    try:
        return float(value)
    except ValueError:
        pass

    if value.endswith("Z"):
        value = value[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "Time must be epoch seconds or ISO8601 (e.g., 2024-01-02T15:04:05)"
        ) from exc

    return parsed.timestamp()


def _parse_ip(value: str) -> str:
    try:
        ipaddress.ip_address(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid IP address: {value}") from exc
    return value


def _parse_cidr(value: str) -> ipaddress._BaseNetwork:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid CIDR: {value}") from exc


def _parse_protocol(value: str) -> str:
    value = value.strip().upper()
    if value in {"TCP", "UDP", "ICMP", "ICMP6", "OTHER"}:
        return value
    if value.isdigit():
        return str(int(value))
    raise argparse.ArgumentTypeError("Protocol must be TCP/UDP/ICMP/ICMP6/OTHER or a number")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="packettracer",
        description="Parse .pcap/.pcapng files and summarize traffic.",
    )
    parser.add_argument("pcap", help="Path to .pcap/.pcapng capture file")
    parser.add_argument(
        "--top",
        type=int,
        default=5,
        help="Top N talkers/flows to display (default: 5)",
    )
    parser.add_argument(
        "--max-packets",
        type=int,
        default=0,
        help="Stop after N packets (0 = all)",
    )
    parser.add_argument(
        "--no-flows",
        action="store_true",
        help="Skip flow summary output",
    )

    parser.add_argument("--time-start", type=_parse_time, help="Filter start time")
    parser.add_argument("--time-end", type=_parse_time, help="Filter end time")
    parser.add_argument("--src-ip", action="append", type=_parse_ip, help="Filter source IP")
    parser.add_argument("--dst-ip", action="append", type=_parse_ip, help="Filter destination IP")
    parser.add_argument("--host", action="append", type=_parse_ip, help="Filter by host (src or dst)")
    parser.add_argument("--src-cidr", action="append", type=_parse_cidr, help="Filter source CIDR")
    parser.add_argument("--dst-cidr", action="append", type=_parse_cidr, help="Filter destination CIDR")
    parser.add_argument("--cidr", action="append", type=_parse_cidr, help="Filter by CIDR (src or dst)")
    parser.add_argument("--src-port", action="append", type=int, help="Filter source port")
    parser.add_argument("--dst-port", action="append", type=int, help="Filter destination port")
    parser.add_argument("--port", action="append", type=int, help="Filter by port (src or dst)")
    parser.add_argument("--protocol", action="append", type=_parse_protocol, help="Filter protocol")

    parser.add_argument("--export-json", help="Write JSON report to path")
    parser.add_argument("--export-csv", help="Write flow CSV report to path")
    parser.add_argument("--export-packets-csv", help="Write packet CSV report to path")
    parser.add_argument(
        "--no-packets",
        action="store_true",
        help="Skip packet records in JSON export",
    )

    return parser


def _build_filters(args: argparse.Namespace) -> FilterSpec:
    return FilterSpec(
        time_start=args.time_start,
        time_end=args.time_end,
        src_ips=set(args.src_ip or []),
        dst_ips=set(args.dst_ip or []),
        hosts=set(args.host or []),
        src_cidrs=list(args.src_cidr or []),
        dst_cidrs=list(args.dst_cidr or []),
        cidrs=list(args.cidr or []),
        src_ports=set(args.src_port or []),
        dst_ports=set(args.dst_port or []),
        ports=set(args.port or []),
        protocols=set(args.protocol or []),
    )


def _write_json(path: str, summary, flows, packets) -> None:
    import pandas as pd

    payload = {
        "summary": summary,
        "flows": pd.DataFrame.from_records(flows).to_dict(orient="records"),
    }
    if packets is not None:
        payload["packets"] = pd.DataFrame.from_records(packets).to_dict(orient="records")

    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)


def _write_csv(path: str, records) -> None:
    import pandas as pd

    df = pd.DataFrame.from_records(records)
    df.to_csv(path, index=False)


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    filters = _build_filters(args)
    collect_packets = bool(args.export_packets_csv or (args.export_json and not args.no_packets))

    stats = analyze_pcap(
        args.pcap,
        max_packets=args.max_packets,
        filters=filters,
        collect_packets=collect_packets,
    )
    print(render_text(stats, path=args.pcap, top_n=args.top, show_flows=not args.no_flows))

    if args.export_json or args.export_csv or args.export_packets_csv:
        summary = summary_dict(stats)
        flows = flows_to_records(stats)
        packets = packets_to_records(stats) if collect_packets else None

        if args.export_json:
            _write_json(args.export_json, summary, flows, packets)
        if args.export_csv:
            _write_csv(args.export_csv, flows)
        if args.export_packets_csv:
            _write_csv(args.export_packets_csv, packets or [])

    return 0
