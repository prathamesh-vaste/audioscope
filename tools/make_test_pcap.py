#!/usr/bin/env python3
"""Generate deterministic golden RTP-prime captures for AudioScope tests."""

from __future__ import annotations

import argparse
import json
import random
import struct
import tempfile
import unittest
from pathlib import Path
from typing import Any, Sequence


PCAP_MAGIC = 0xA1B2C3D4
PCAP_LINKTYPE_ETHERNET = 1
MEDIA_PORT = 46000
RTP_CLOCK_HZ = 48_000
FRAME_SAMPLES = 480
RTP_PRIME_HEADER_SIZE = 32
SSRC = 0x1A2B3C4D
BASE_SEQUENCE = 32_000
CAPTURE_EPOCH_NS = 1_700_000_000_000_000_000


def internet_checksum(data: bytes) -> int:
    """Return the RFC 1071 one's-complement checksum."""
    if len(data) % 2:
        data += b"\x00"
    words = struct.unpack(f"!{len(data) // 2}H", data)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def make_rtp_prime(source_index: int) -> bytes:
    sequence = (BASE_SEQUENCE + source_index) & 0xFFFF
    timestamp = source_index * FRAME_SAMPLES
    sender_ns = 5_000_000_000 + source_index * 10_000_000
    header = struct.pack(
        "!BBHIIHHQIBBH",
        0x90,
        100,
        sequence,
        timestamp,
        SSRC,
        0xBEDE,
        4,
        sender_ns,
        FRAME_SAMPLES,
        1,
        2,
        0,
    )
    payload = bytes((source_index + offset) & 0xFF for offset in range(160))
    assert len(header) == RTP_PRIME_HEADER_SIZE
    return header + payload


def make_ethernet_udp_frame(rtp_packet: bytes, ip_id: int) -> bytes:
    source_ip = b"\x0a\x00\x00\x01"
    destination_ip = b"\x0a\x00\x00\x02"
    udp = struct.pack("!HHHH", 45_000, MEDIA_PORT, 8 + len(rtp_packet), 0) + rtp_packet
    ip_without_checksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(udp),
        ip_id & 0xFFFF,
        0x4000,
        64,
        17,
        0,
        source_ip,
        destination_ip,
    )
    ip = ip_without_checksum[:10] + struct.pack("!H", internet_checksum(ip_without_checksum))
    ip += ip_without_checksum[12:]
    ethernet = bytes.fromhex("0200000000020200000000010800")
    return ethernet + ip + udp


def write_pcap(path: Path, records: Sequence[tuple[int, bytes]]) -> None:
    with path.open("wb") as output:
        output.write(struct.pack("<IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, 65_535,
                                 PCAP_LINKTYPE_ETHERNET))
        for timestamp_ns, frame in records:
            seconds, nanoseconds = divmod(timestamp_ns, 1_000_000_000)
            microseconds = nanoseconds // 1_000
            output.write(struct.pack("<IIII", seconds, microseconds, len(frame), len(frame)))
            output.write(frame)


def read_pcap(path: Path) -> list[tuple[int, bytes]]:
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError("truncated pcap global header")
    magic, major, minor, _, _, _, linktype = struct.unpack_from("<IHHIIII", data)
    if (magic, major, minor, linktype) != (PCAP_MAGIC, 2, 4, PCAP_LINKTYPE_ETHERNET):
        raise ValueError("unsupported pcap format")
    records: list[tuple[int, bytes]] = []
    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError("truncated pcap record header")
        seconds, microseconds, captured_length, original_length = struct.unpack_from(
            "<IIII", data, offset)
        offset += 16
        if captured_length != original_length or offset + captured_length > len(data):
            raise ValueError("truncated pcap record")
        frame = data[offset:offset + captured_length]
        offset += captured_length
        records.append((seconds * 1_000_000_000 + microseconds * 1_000, frame))
    return records


def parse_rtp_prime(frame: bytes) -> dict[str, Any]:
    if len(frame) < 14 + 20 + 8 + RTP_PRIME_HEADER_SIZE:
        raise ValueError("truncated Ethernet/IP/UDP/RTP-prime frame")
    if frame[12:14] != b"\x08\x00" or frame[23] != 17:
        raise ValueError("record is not Ethernet/IPv4/UDP")
    ip_header_size = (frame[14] & 0x0F) * 4
    udp_offset = 14 + ip_header_size
    _, destination_port, udp_length, _ = struct.unpack_from("!HHHH", frame, udp_offset)
    if destination_port != MEDIA_PORT:
        raise ValueError("unexpected UDP destination port")
    rtp_offset = udp_offset + 8
    rtp = frame[rtp_offset:udp_offset + udp_length]
    fields = struct.unpack_from("!BBHIIHHQIBBH", rtp)
    if fields[0] != 0x90 or fields[1] & 0x7F != 100 or fields[5:7] != (0xBEDE, 4):
        raise ValueError("invalid RTP-prime header")
    return {
        "sequence": fields[2],
        "timestamp": fields[3],
        "ssrc": fields[4],
        "sender_mono_ns": fields[7],
        "payload_size": len(rtp) - RTP_PRIME_HEADER_SIZE,
    }


def count_missing(sequences: Sequence[int]) -> int:
    unique = set(sequences)
    return max(unique) - min(unique) + 1 - len(unique) if unique else 0


def count_reordered(sequences: Sequence[int]) -> int:
    highest = -1
    seen: set[int] = set()
    reordered = 0
    for sequence in sequences:
        if sequence in seen:
            continue
        if sequence < highest:
            reordered += 1
        highest = max(highest, sequence)
        seen.add(sequence)
    return reordered


def rfc3550_jitter_us(records: Sequence[tuple[int, bytes]]) -> float:
    jitter = 0.0
    previous_transit: float | None = None
    for arrival_ns, frame in records:
        packet = parse_rtp_prime(frame)
        arrival_units = (arrival_ns - CAPTURE_EPOCH_NS) * RTP_CLOCK_HZ / 1_000_000_000
        transit = arrival_units - packet["timestamp"]
        if previous_transit is not None:
            delta = abs(transit - previous_transit)
            jitter += (delta - jitter) / 16.0
        previous_transit = transit
    return jitter * 1_000_000 / RTP_CLOCK_HZ


def generate_capture(capture_path: Path, sidecar_path: Path, packet_count: int,
                     seed: int) -> dict[str, Any]:
    if packet_count < 20 or packet_count > 32_000:
        raise ValueError("packet count must be between 20 and 32000")
    rng = random.Random(seed)
    eligible = list(range(2, packet_count - 2))
    loss_count = max(1, packet_count * 5 // 100)
    lost_indices = sorted(rng.sample(eligible, loss_count))
    surviving = [index for index in range(packet_count) if index not in set(lost_indices)]

    reorder_pair_count = max(1, packet_count // 50)
    candidate_positions = list(range(2, len(surviving) - 2, 3))
    reorder_positions = sorted(rng.sample(candidate_positions, reorder_pair_count))
    for position in reorder_positions:
        surviving[position], surviving[position + 1] = surviving[position + 1], surviving[position]

    duplicate_count = max(1, packet_count // 50)
    duplicate_positions = sorted(rng.sample(range(2, len(surviving) - 2), duplicate_count),
                                 reverse=True)
    duplicated_source_indices: list[int] = []
    for position in duplicate_positions:
        duplicated_source_indices.append(surviving[position])
        surviving.insert(position + 1, surviving[position])
    duplicated_source_indices.sort()

    jitter_pattern_us: list[int] = []
    records: list[tuple[int, bytes]] = []
    for arrival_index, source_index in enumerate(surviving):
        jitter_us = rng.randint(-2_000, 2_000)
        jitter_pattern_us.append(jitter_us)
        arrival_ns = CAPTURE_EPOCH_NS + arrival_index * 10_000_000 + jitter_us * 1_000
        rtp = make_rtp_prime(source_index)
        records.append((arrival_ns, make_ethernet_udp_frame(rtp, arrival_index)))
    write_pcap(capture_path, records)

    sequences = [parse_rtp_prime(frame)["sequence"] for _, frame in records]
    truth: dict[str, Any] = {
        "v": 1,
        "seed": seed,
        "pcap": {
            "linktype": "ETHERNET",
            "media_port": MEDIA_PORT,
            "timestamp_resolution": "microseconds",
        },
        "stream": {
            "ssrc": SSRC,
            "base_sequence": BASE_SEQUENCE,
            "clock_rate_hz": RTP_CLOCK_HZ,
            "frame_samples": FRAME_SAMPLES,
            "payload_bytes": 160,
        },
        "source_packets": packet_count,
        "capture_records": len(records),
        "injected": {
            "lost_source_indices": lost_indices,
            "lost_packets": len(lost_indices),
            "reorder_swap_positions": reorder_positions,
            "reordered_packets": count_reordered(sequences),
            "duplicate_source_indices": duplicated_source_indices,
            "duplicate_packets": len(duplicated_source_indices),
            "arrival_jitter_us": jitter_pattern_us,
        },
        "expected_metrics": {
            "expected": packet_count,
            "received_unique": len(set(sequences)),
            "lost": count_missing(sequences),
            "reordered": count_reordered(sequences),
            "duplicates": len(sequences) - len(set(sequences)),
            "jitter_rfc3550_us": round(rfc3550_jitter_us(records), 6),
        },
    }
    sidecar_path.write_text(json.dumps(truth, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return truth


class GeneratorAcceptanceTest(unittest.TestCase):
    def test_capture_matches_ground_truth(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "golden.pcap"
            sidecar = Path(directory) / "golden.json"
            truth = generate_capture(capture, sidecar, packet_count=100, seed=7)

            records = read_pcap(capture)
            self.assertEqual(len(records), truth["capture_records"])
            self.assertEqual(truth, json.loads(sidecar.read_text(encoding="utf-8")))
            self.assertEqual(truth["source_packets"], 100)
            self.assertGreater(truth["injected"]["lost_packets"], 0)
            self.assertGreater(truth["injected"]["reordered_packets"], 0)
            self.assertGreater(truth["injected"]["duplicate_packets"], 0)
            self.assertGreater(truth["expected_metrics"]["jitter_rfc3550_us"], 0.0)

            sequences = [parse_rtp_prime(record[1])["sequence"] for record in records]
            self.assertEqual(len(sequences) - len(set(sequences)),
                             truth["expected_metrics"]["duplicates"])
            self.assertEqual(count_missing(sequences), truth["expected_metrics"]["lost"])
            self.assertEqual(count_reordered(sequences),
                             truth["expected_metrics"]["reordered"])


def run_self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(GeneratorAcceptanceTest)
    return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", type=Path, help="output .pcap path")
    parser.add_argument("--sidecar", type=Path, help="ground-truth JSON path")
    parser.add_argument("--packets", type=int, default=1_000, help="source packet count")
    parser.add_argument("--seed", type=int, default=1, help="deterministic random seed")
    parser.add_argument("--self-test", action="store_true", help="run acceptance test")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.self_test:
        return run_self_test()
    if args.output is None:
        raise SystemExit("output path is required unless --self-test is used")
    sidecar = args.sidecar or args.output.with_suffix(".json")
    truth = generate_capture(args.output, sidecar, args.packets, args.seed)
    print(f"wrote {args.output} ({truth['capture_records']} records)")
    print(f"wrote {sidecar}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
