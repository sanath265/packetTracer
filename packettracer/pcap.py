from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple
import ipaddress
import socket

import dpkt

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1",  # little-endian
    b"\xa1\xb2\xc3\xd4",  # big-endian
    b"\x4d\x3c\xb2\xa1",  # nanosecond-resolution, little-endian
    b"\xa1\xb2\x3c\x4d",  # nanosecond-resolution, big-endian
}

PROTO_NAMES = {
    6: "TCP",
    17: "UDP",
    1: "ICMP",
    58: "ICMP6",
}

FlowKey = Tuple[str, str, Optional[int], Optional[int], str]
ConnKey = Tuple[str, int, str, int]


@dataclass
class TalkerStats:
    packets: int = 0
    bytes: int = 0


@dataclass
class FlowStats:
    packets: int = 0
    bytes: int = 0
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None
    retransmissions: int = 0
    out_of_order: int = 0
    rtt_samples: int = 0
    rtt_sum: float = 0.0
    rtt_min: Optional[float] = None
    rtt_max: Optional[float] = None
    handshake_rtt: Optional[float] = None


@dataclass
class PacketRecord:
    ts: float
    src: str
    dst: str
    sport: Optional[int]
    dport: Optional[int]
    protocol: str
    length: int
    tcp_flags: Optional[str] = None
    tcp_seq: Optional[int] = None
    tcp_ack: Optional[int] = None
    retransmission: bool = False
    out_of_order: bool = False

    def to_dict(self) -> Dict[str, Optional[object]]:
        return {
            "ts": self.ts,
            "ts_iso": _format_ts(self.ts),
            "src": self.src,
            "dst": self.dst,
            "sport": self.sport,
            "dport": self.dport,
            "protocol": self.protocol,
            "length": self.length,
            "tcp_flags": self.tcp_flags,
            "tcp_seq": self.tcp_seq,
            "tcp_ack": self.tcp_ack,
            "retransmission": self.retransmission,
            "out_of_order": self.out_of_order,
        }


@dataclass
class FilterSpec:
    time_start: Optional[float] = None
    time_end: Optional[float] = None
    src_ips: Set[str] = field(default_factory=set)
    dst_ips: Set[str] = field(default_factory=set)
    hosts: Set[str] = field(default_factory=set)
    src_cidrs: List[ipaddress._BaseNetwork] = field(default_factory=list)
    dst_cidrs: List[ipaddress._BaseNetwork] = field(default_factory=list)
    cidrs: List[ipaddress._BaseNetwork] = field(default_factory=list)
    src_ports: Set[int] = field(default_factory=set)
    dst_ports: Set[int] = field(default_factory=set)
    ports: Set[int] = field(default_factory=set)
    protocols: Set[str] = field(default_factory=set)

    def requires_ip(self) -> bool:
        return bool(
            self.src_ips
            or self.dst_ips
            or self.hosts
            or self.src_cidrs
            or self.dst_cidrs
            or self.cidrs
            or self.src_ports
            or self.dst_ports
            or self.ports
            or self.protocols
        )


@dataclass
class TcpDirState:
    next_seq: Optional[int] = None
    pending: Dict[int, float] = field(default_factory=dict)


@dataclass
class TcpConnState:
    client: Optional[Tuple[str, int]] = None
    server: Optional[Tuple[str, int]] = None
    syn_ts: Optional[float] = None
    synack_ts: Optional[float] = None
    dir_states: Dict[FlowKey, TcpDirState] = field(default_factory=dict)


@dataclass
class Stats:
    total_packets: int = 0
    total_bytes: int = 0
    ipv4_packets: int = 0
    ipv6_packets: int = 0
    non_ip_packets: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0
    icmp6_packets: int = 0
    other_l4_packets: int = 0
    errors: int = 0
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None
    src_talkers: Dict[str, TalkerStats] = field(default_factory=dict)
    dst_talkers: Dict[str, TalkerStats] = field(default_factory=dict)
    flows: Dict[FlowKey, FlowStats] = field(default_factory=dict)
    packets: List[PacketRecord] = field(default_factory=list)


def _inet_to_str(addr: bytes) -> str:
    if len(addr) == 4:
        return socket.inet_ntop(socket.AF_INET, addr)
    if len(addr) == 16:
        return socket.inet_ntop(socket.AF_INET6, addr)
    return "?"


def _open_reader(fh):
    header = fh.read(4)
    fh.seek(0)
    if header == PCAPNG_MAGIC:
        return dpkt.pcapng.Reader(fh)
    if header in PCAP_MAGIC:
        return dpkt.pcap.Reader(fh)
    try:
        return dpkt.pcapng.Reader(fh)
    except Exception:
        fh.seek(0)
        return dpkt.pcap.Reader(fh)


def _update_talker(talkers: Dict[str, TalkerStats], ip: str, size: int) -> None:
    entry = talkers.get(ip)
    if entry is None:
        entry = TalkerStats()
        talkers[ip] = entry
    entry.packets += 1
    entry.bytes += size


def _get_flow(flows: Dict[FlowKey, FlowStats], key: FlowKey, ts: float) -> FlowStats:
    entry = flows.get(key)
    if entry is None:
        entry = FlowStats(first_ts=ts, last_ts=ts)
        flows[key] = entry
    else:
        if entry.first_ts is None or ts < entry.first_ts:
            entry.first_ts = ts
        if entry.last_ts is None or ts > entry.last_ts:
            entry.last_ts = ts
    return entry


def _conn_key(src: str, sport: int, dst: str, dport: int) -> ConnKey:
    a = (src, sport)
    b = (dst, dport)
    if a <= b:
        return (a[0], a[1], b[0], b[1])
    return (b[0], b[1], a[0], a[1])


def _update_rtt(flow: FlowStats, delta: float) -> None:
    flow.rtt_samples += 1
    flow.rtt_sum += delta
    if flow.rtt_min is None or delta < flow.rtt_min:
        flow.rtt_min = delta
    if flow.rtt_max is None or delta > flow.rtt_max:
        flow.rtt_max = delta


def _tcp_flags_str(flags: int) -> str:
    parts = []
    if flags & dpkt.tcp.TH_SYN:
        parts.append("S")
    if flags & dpkt.tcp.TH_ACK:
        parts.append("A")
    if flags & dpkt.tcp.TH_FIN:
        parts.append("F")
    if flags & dpkt.tcp.TH_RST:
        parts.append("R")
    if flags & dpkt.tcp.TH_PUSH:
        parts.append("P")
    if flags & dpkt.tcp.TH_URG:
        parts.append("U")
    if flags & dpkt.tcp.TH_ECE:
        parts.append("E")
    if flags & dpkt.tcp.TH_CWR:
        parts.append("C")
    return "".join(parts) if parts else "-"


def _time_matches(filters: FilterSpec, ts: float) -> bool:
    if filters.time_start is not None and ts < filters.time_start:
        return False
    if filters.time_end is not None and ts > filters.time_end:
        return False
    return True


def _ip_in_any(ip_obj: ipaddress._BaseAddress, networks: List[ipaddress._BaseNetwork]) -> bool:
    return any(ip_obj in net for net in networks)


def _matches_filters(
    filters: FilterSpec,
    ts: float,
    src: str,
    dst: str,
    sport: Optional[int],
    dport: Optional[int],
    proto_label: str,
    proto_num: int,
) -> bool:
    if not _time_matches(filters, ts):
        return False

    if filters.src_ips and src not in filters.src_ips:
        return False
    if filters.dst_ips and dst not in filters.dst_ips:
        return False
    if filters.hosts and src not in filters.hosts and dst not in filters.hosts:
        return False

    if filters.src_ports and (sport is None or sport not in filters.src_ports):
        return False
    if filters.dst_ports and (dport is None or dport not in filters.dst_ports):
        return False
    if filters.ports and (sport not in filters.ports and dport not in filters.ports):
        return False

    if filters.protocols:
        if proto_label not in filters.protocols and str(proto_num) not in filters.protocols:
            return False

    if filters.src_cidrs or filters.dst_cidrs or filters.cidrs:
        try:
            src_ip = ipaddress.ip_address(src)
            dst_ip = ipaddress.ip_address(dst)
        except ValueError:
            return False
        if filters.src_cidrs and not _ip_in_any(src_ip, filters.src_cidrs):
            return False
        if filters.dst_cidrs and not _ip_in_any(dst_ip, filters.dst_cidrs):
            return False
        if filters.cidrs and not (_ip_in_any(src_ip, filters.cidrs) or _ip_in_any(dst_ip, filters.cidrs)):
            return False

    return True


def _update_tcp_tracking(
    stats: Stats,
    conn: TcpConnState,
    flow_key: FlowKey,
    reverse_flow_key: FlowKey,
    tcp: dpkt.tcp.TCP,
    ts: float,
) -> Tuple[bool, bool]:
    retrans = False
    out_of_order = False

    seq = int(tcp.seq)
    ack = int(tcp.ack)
    flags = tcp.flags
    payload_len = len(tcp.data)
    seq_len = payload_len
    if flags & dpkt.tcp.TH_SYN:
        seq_len += 1
    if flags & dpkt.tcp.TH_FIN:
        seq_len += 1

    dir_state = conn.dir_states.setdefault(flow_key, TcpDirState())

    if seq_len > 0:
        if dir_state.next_seq is None:
            dir_state.next_seq = seq + seq_len
        else:
            if seq == dir_state.next_seq:
                dir_state.next_seq = seq + seq_len
            elif seq > dir_state.next_seq:
                out_of_order = True
                dir_state.next_seq = max(dir_state.next_seq, seq + seq_len)
            else:
                retrans = True

        if payload_len > 0:
            seq_end = seq + payload_len
            if seq_end not in dir_state.pending:
                dir_state.pending[seq_end] = ts

    if flags & dpkt.tcp.TH_ACK and ack > 0:
        other_state = conn.dir_states.setdefault(reverse_flow_key, TcpDirState())
        if other_state.pending:
            acked = [key for key in other_state.pending.keys() if key <= ack]
            for key in acked:
                sent_ts = other_state.pending.pop(key)
                rtt = ts - sent_ts
                reverse_flow = stats.flows.get(reverse_flow_key)
                if reverse_flow is not None:
                    _update_rtt(reverse_flow, rtt)

    return retrans, out_of_order


def analyze_pcap(
    path: str,
    max_packets: int = 0,
    filters: Optional[FilterSpec] = None,
    collect_packets: bool = False,
) -> Stats:
    stats = Stats()
    active_filters = filters or FilterSpec()
    tcp_connections: Dict[ConnKey, TcpConnState] = {}

    with open(path, "rb") as fh:
        reader = _open_reader(fh)
        for idx, (ts, buf) in enumerate(reader, start=1):
            if max_packets and idx > max_packets:
                break
            if active_filters and not _time_matches(active_filters, ts):
                continue

            try:
                eth = dpkt.ethernet.Ethernet(buf)
            except (dpkt.UnpackError, ValueError):
                stats.errors += 1
                continue

            if isinstance(eth.data, dpkt.ip.IP):
                ip = eth.data
                proto_num = int(ip.p)
                is_ipv4 = True
            elif isinstance(eth.data, dpkt.ip6.IP6):
                ip = eth.data
                proto_num = int(ip.nxt)
                is_ipv4 = False
            else:
                if active_filters.requires_ip():
                    continue
                stats.total_packets += 1
                stats.total_bytes += len(buf)
                stats.non_ip_packets += 1
                if stats.first_ts is None or ts < stats.first_ts:
                    stats.first_ts = ts
                if stats.last_ts is None or ts > stats.last_ts:
                    stats.last_ts = ts
                continue

            src = _inet_to_str(ip.src)
            dst = _inet_to_str(ip.dst)
            l4 = ip.data
            proto_label = PROTO_NAMES.get(proto_num, "OTHER")
            sport = None
            dport = None
            tcp = None
            retrans = False
            out_of_order = False

            if isinstance(l4, dpkt.tcp.TCP):
                tcp = l4
                proto_label = "TCP"
                sport = int(tcp.sport)
                dport = int(tcp.dport)
            elif isinstance(l4, dpkt.udp.UDP):
                proto_label = "UDP"
                sport = int(l4.sport)
                dport = int(l4.dport)
            elif isinstance(l4, dpkt.icmp.ICMP):
                proto_label = "ICMP"
            elif isinstance(l4, dpkt.icmp6.ICMP6):
                proto_label = "ICMP6"

            if not _matches_filters(
                active_filters,
                ts,
                src,
                dst,
                sport,
                dport,
                proto_label,
                proto_num,
            ):
                continue

            stats.total_packets += 1
            stats.total_bytes += len(buf)
            if stats.first_ts is None or ts < stats.first_ts:
                stats.first_ts = ts
            if stats.last_ts is None or ts > stats.last_ts:
                stats.last_ts = ts

            if is_ipv4:
                stats.ipv4_packets += 1
            else:
                stats.ipv6_packets += 1

            if proto_label == "TCP":
                stats.tcp_packets += 1
            elif proto_label == "UDP":
                stats.udp_packets += 1
            elif proto_label == "ICMP":
                stats.icmp_packets += 1
            elif proto_label == "ICMP6":
                stats.icmp6_packets += 1
            else:
                stats.other_l4_packets += 1

            _update_talker(stats.src_talkers, src, len(buf))
            _update_talker(stats.dst_talkers, dst, len(buf))

            flow_key: FlowKey = (src, dst, sport, dport, proto_label)
            flow = _get_flow(stats.flows, flow_key, ts)
            flow.packets += 1
            flow.bytes += len(buf)

            if tcp is not None and sport is not None and dport is not None:
                conn_key = _conn_key(src, sport, dst, dport)
                conn = tcp_connections.setdefault(conn_key, TcpConnState())
                reverse_flow_key: FlowKey = (dst, src, dport, sport, "TCP")
                retrans, out_of_order = _update_tcp_tracking(
                    stats,
                    conn,
                    flow_key,
                    reverse_flow_key,
                    tcp,
                    ts,
                )

                if retrans:
                    flow.retransmissions += 1
                if out_of_order:
                    flow.out_of_order += 1

                flags = tcp.flags
                if flags & dpkt.tcp.TH_SYN:
                    if not (flags & dpkt.tcp.TH_ACK):
                        if conn.syn_ts is None:
                            conn.syn_ts = ts
                            conn.client = (src, sport)
                            conn.server = (dst, dport)
                    else:
                        if conn.syn_ts is not None and conn.synack_ts is None:
                            if conn.client == (dst, dport):
                                conn.synack_ts = ts
                                rtt = ts - conn.syn_ts
                                client_flow_key: FlowKey = (
                                    conn.client[0],
                                    conn.server[0],
                                    conn.client[1],
                                    conn.server[1],
                                    "TCP",
                                )
                                client_flow = stats.flows.get(client_flow_key)
                                if client_flow is not None:
                                    client_flow.handshake_rtt = rtt
                                    _update_rtt(client_flow, rtt)

            if collect_packets:
                stats.packets.append(
                    PacketRecord(
                        ts=ts,
                        src=src,
                        dst=dst,
                        sport=sport,
                        dport=dport,
                        protocol=proto_label,
                        length=len(buf),
                        tcp_flags=_tcp_flags_str(tcp.flags) if tcp is not None else None,
                        tcp_seq=int(tcp.seq) if tcp is not None else None,
                        tcp_ack=int(tcp.ack) if tcp is not None else None,
                        retransmission=retrans,
                        out_of_order=out_of_order,
                    )
                )

    return stats


def _format_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts).isoformat(sep=" ", timespec="seconds")


def _to_ms(value: Optional[float]) -> Optional[float]:
    if value is None:
        return None
    return value * 1000.0


def _top_items(mapping, top_n: int):
    return sorted(
        mapping.items(),
        key=lambda kv: (kv[1].packets, kv[1].bytes),
        reverse=True,
    )[:top_n]


def _format_flow_key(key: FlowKey) -> str:
    src, dst, sport, dport, proto = key
    src_part = f"{src}:{sport}" if sport is not None else src
    dst_part = f"{dst}:{dport}" if dport is not None else dst
    return f"{src_part} -> {dst_part} [{proto}]"


def _aggregate_rtt(stats: Stats) -> Tuple[int, Optional[float], Optional[float], Optional[float]]:
    samples = 0
    total = 0.0
    min_val = None
    max_val = None
    for flow in stats.flows.values():
        if flow.rtt_samples:
            samples += flow.rtt_samples
            total += flow.rtt_sum
            if flow.rtt_min is not None:
                min_val = flow.rtt_min if min_val is None else min(min_val, flow.rtt_min)
            if flow.rtt_max is not None:
                max_val = flow.rtt_max if max_val is None else max(max_val, flow.rtt_max)
    avg = (total / samples) if samples else None
    return samples, min_val, avg, max_val


def render_text(stats: Stats, path: str, top_n: int = 5, show_flows: bool = True) -> str:
    top_n = max(top_n, 0)
    lines = []
    lines.append("PacketTracer Summary")
    lines.append(f"File: {path}")

    if stats.first_ts is not None and stats.last_ts is not None:
        duration = stats.last_ts - stats.first_ts
        lines.append(
            f"Capture: {_format_ts(stats.first_ts)} -> {_format_ts(stats.last_ts)} ({duration:.3f}s)"
        )

    lines.append(f"Total packets: {stats.total_packets}")
    lines.append(f"Total bytes: {stats.total_bytes}")
    if stats.errors:
        lines.append(f"Decode errors: {stats.errors}")

    lines.append("L3 Summary")
    lines.append(f"IPv4 packets: {stats.ipv4_packets}")
    lines.append(f"IPv6 packets: {stats.ipv6_packets}")
    lines.append(f"Non-IP packets: {stats.non_ip_packets}")

    lines.append("L4 Summary")
    lines.append(f"TCP packets: {stats.tcp_packets}")
    lines.append(f"UDP packets: {stats.udp_packets}")
    lines.append(f"ICMP packets: {stats.icmp_packets}")
    lines.append(f"ICMP6 packets: {stats.icmp6_packets}")
    lines.append(f"Other L4 packets: {stats.other_l4_packets}")

    flow_count = len(stats.flows)
    lines.append(f"Total flows: {flow_count}")
    total_retrans = sum(flow.retransmissions for flow in stats.flows.values())
    total_ooo = sum(flow.out_of_order for flow in stats.flows.values())
    lines.append(f"TCP retransmissions: {total_retrans}")
    lines.append(f"TCP out-of-order: {total_ooo}")

    rtt_samples, rtt_min, rtt_avg, rtt_max = _aggregate_rtt(stats)
    if rtt_samples:
        lines.append(
            "RTT (ms): "
            f"samples={rtt_samples} min={_to_ms(rtt_min):.2f} "
            f"avg={_to_ms(rtt_avg):.2f} max={_to_ms(rtt_max):.2f}"
        )

    lines.append("Top Source Talkers (by packets)")
    if stats.src_talkers and top_n > 0:
        for idx, (ip, entry) in enumerate(_top_items(stats.src_talkers, top_n), start=1):
            lines.append(f"{idx}. {ip} packets={entry.packets} bytes={entry.bytes}")
    else:
        lines.append("No source talkers.")

    lines.append("Top Destination Talkers (by packets)")
    if stats.dst_talkers and top_n > 0:
        for idx, (ip, entry) in enumerate(_top_items(stats.dst_talkers, top_n), start=1):
            lines.append(f"{idx}. {ip} packets={entry.packets} bytes={entry.bytes}")
    else:
        lines.append("No destination talkers.")

    if show_flows:
        lines.append("Top Flows (by packets)")
        if stats.flows and top_n > 0:
            for idx, (key, entry) in enumerate(_top_items(stats.flows, top_n), start=1):
                rtt_avg = entry.rtt_sum / entry.rtt_samples if entry.rtt_samples else None
                rtt_str = f"rtt_avg_ms={_to_ms(rtt_avg):.2f}" if rtt_avg is not None else ""
                hs_str = (
                    f"handshake_ms={_to_ms(entry.handshake_rtt):.2f}"
                    if entry.handshake_rtt is not None
                    else ""
                )
                extra = " ".join(part for part in [rtt_str, hs_str] if part)
                if extra:
                    extra = " " + extra
                lines.append(
                    f"{idx}. {_format_flow_key(key)} packets={entry.packets} bytes={entry.bytes} "
                    f"retrans={entry.retransmissions} ooo={entry.out_of_order}{extra}"
                )
        else:
            lines.append("No flows.")

    return "\n".join(lines)


def summary_dict(stats: Stats) -> Dict[str, Optional[object]]:
    rtt_samples, rtt_min, rtt_avg, rtt_max = _aggregate_rtt(stats)
    return {
        "total_packets": stats.total_packets,
        "total_bytes": stats.total_bytes,
        "ipv4_packets": stats.ipv4_packets,
        "ipv6_packets": stats.ipv6_packets,
        "non_ip_packets": stats.non_ip_packets,
        "tcp_packets": stats.tcp_packets,
        "udp_packets": stats.udp_packets,
        "icmp_packets": stats.icmp_packets,
        "icmp6_packets": stats.icmp6_packets,
        "other_l4_packets": stats.other_l4_packets,
        "decode_errors": stats.errors,
        "first_ts": stats.first_ts,
        "last_ts": stats.last_ts,
        "first_ts_iso": _format_ts(stats.first_ts) if stats.first_ts is not None else None,
        "last_ts_iso": _format_ts(stats.last_ts) if stats.last_ts is not None else None,
        "flow_count": len(stats.flows),
        "tcp_retransmissions": sum(flow.retransmissions for flow in stats.flows.values()),
        "tcp_out_of_order": sum(flow.out_of_order for flow in stats.flows.values()),
        "rtt_samples": rtt_samples,
        "rtt_min_ms": _to_ms(rtt_min),
        "rtt_avg_ms": _to_ms(rtt_avg),
        "rtt_max_ms": _to_ms(rtt_max),
    }


def flows_to_records(stats: Stats) -> List[Dict[str, Optional[object]]]:
    records = []
    for key, entry in stats.flows.items():
        src, dst, sport, dport, proto = key
        duration = None
        if entry.first_ts is not None and entry.last_ts is not None:
            duration = entry.last_ts - entry.first_ts
        rtt_avg = entry.rtt_sum / entry.rtt_samples if entry.rtt_samples else None
        records.append(
            {
                "src": src,
                "dst": dst,
                "sport": sport,
                "dport": dport,
                "protocol": proto,
                "packets": entry.packets,
                "bytes": entry.bytes,
                "first_ts": entry.first_ts,
                "last_ts": entry.last_ts,
                "first_ts_iso": _format_ts(entry.first_ts) if entry.first_ts is not None else None,
                "last_ts_iso": _format_ts(entry.last_ts) if entry.last_ts is not None else None,
                "duration_s": duration,
                "retransmissions": entry.retransmissions,
                "out_of_order": entry.out_of_order,
                "rtt_samples": entry.rtt_samples,
                "rtt_min_ms": _to_ms(entry.rtt_min),
                "rtt_avg_ms": _to_ms(rtt_avg),
                "rtt_max_ms": _to_ms(entry.rtt_max),
                "handshake_rtt_ms": _to_ms(entry.handshake_rtt),
            }
        )
    return records


def packets_to_records(stats: Stats) -> List[Dict[str, Optional[object]]]:
    return [packet.to_dict() for packet in stats.packets]
