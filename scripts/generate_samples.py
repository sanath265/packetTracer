#!/usr/bin/env python3
"""Generate small sample .pcap files without external dependencies."""

from __future__ import annotations

import os
import struct
import time
from typing import Iterable, List, Tuple

LINKTYPE_ETHERNET = 1


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def mac(addr: str) -> bytes:
    return bytes(int(x, 16) for x in addr.split(":"))


def ipv4(addr: str) -> bytes:
    return bytes(int(x) for x in addr.split("."))


def build_eth(payload: bytes, eth_type: int = 0x0800) -> bytes:
    dst = mac("66:55:44:33:22:11")
    src = mac("11:22:33:44:55:66")
    return struct.pack("!6s6sH", dst, src, eth_type) + payload


def build_ipv4(proto: int, src: str, dst: str, payload: bytes, ident: int = 0) -> bytes:
    version_ihl = 0x45
    tos = 0
    total_len = 20 + len(payload)
    flags_frag = 0
    ttl = 64
    checksum_placeholder = 0
    src_bytes = ipv4(src)
    dst_bytes = ipv4(dst)

    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        tos,
        total_len,
        ident,
        flags_frag,
        ttl,
        proto,
        checksum_placeholder,
        src_bytes,
        dst_bytes,
    )
    ip_checksum = checksum(header)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl,
        tos,
        total_len,
        ident,
        flags_frag,
        ttl,
        proto,
        ip_checksum,
        src_bytes,
        dst_bytes,
    )
    return header + payload


def build_udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    checksum_field = 0
    return struct.pack("!HHHH", src_port, dst_port, length, checksum_field) + payload


def build_tcp_syn(src_port: int, dst_port: int, seq: int = 1) -> bytes:
    data_offset = 5
    flags = 0x02  # SYN
    window = 65535
    checksum_field = 0
    urg_ptr = 0
    offset_flags = (data_offset << 12) | flags
    return struct.pack(
        "!HHIIHHHH",
        src_port,
        dst_port,
        seq,
        0,
        offset_flags,
        window,
        checksum_field,
        urg_ptr,
    )


def build_icmp_echo(ident: int = 1, seq: int = 1, payload: bytes = b"ping") -> bytes:
    icmp_type = 8
    icmp_code = 0
    checksum_field = 0
    header = struct.pack("!BBHHH", icmp_type, icmp_code, checksum_field, ident, seq)
    icmp_checksum = checksum(header + payload)
    return struct.pack("!BBHHH", icmp_type, icmp_code, icmp_checksum, ident, seq) + payload


def pcap_global_header() -> bytes:
    return struct.pack(
        "<IHHIIII",
        0xA1B2C3D4,
        2,
        4,
        0,
        0,
        65535,
        LINKTYPE_ETHERNET,
    )


def pcap_packet(ts: float, data: bytes) -> bytes:
    ts_sec = int(ts)
    ts_usec = int((ts - ts_sec) * 1_000_000)
    return struct.pack("<IIII", ts_sec, ts_usec, len(data), len(data)) + data


def write_pcap(path: str, packets: Iterable[bytes]) -> None:
    now = time.time()
    with open(path, "wb") as fh:
        fh.write(pcap_global_header())
        for idx, pkt in enumerate(packets):
            fh.write(pcap_packet(now + idx * 0.001, pkt))


def generate_samples(out_dir: str) -> List[Tuple[str, int]]:
    os.makedirs(out_dir, exist_ok=True)

    udp_payload = b"ping"
    udp = build_udp(12345, 80, udp_payload)
    ip_udp = build_ipv4(17, "10.0.0.1", "10.0.0.2", udp)
    eth_udp = build_eth(ip_udp)

    tcp_syn = build_tcp_syn(54321, 443)
    ip_tcp = build_ipv4(6, "10.0.0.3", "10.0.0.4", tcp_syn)
    eth_tcp = build_eth(ip_tcp)

    icmp = build_icmp_echo()
    ip_icmp = build_ipv4(1, "10.0.0.5", "10.0.0.6", icmp)
    eth_icmp = build_eth(ip_icmp)

    sample_main = os.path.join(out_dir, "sample.pcap")
    sample_udp_only = os.path.join(out_dir, "sample_udp.pcap")

    write_pcap(sample_main, [eth_udp, eth_tcp, eth_icmp])
    write_pcap(sample_udp_only, [eth_udp])

    return [
        (sample_main, 3),
        (sample_udp_only, 1),
    ]


def main() -> int:
    out_dir = os.path.join(os.path.dirname(__file__), "..", "samples")
    out_dir = os.path.abspath(out_dir)
    created = generate_samples(out_dir)
    print("Generated:")
    for path, count in created:
        print(f"- {path} ({count} packet{'s' if count != 1 else ''})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
