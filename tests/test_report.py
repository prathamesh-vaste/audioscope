#!/usr/bin/env python3
"""Exercise the real report CLI with a scripted multi-stream session."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> int:
    executable = Path(sys.argv[1])
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        session = root / "session.jsonl"
        reports = [root / "report-one", root / "report-two"]
        records = [
            {"kind": "bucket", "t_mono_ns": 1_000_000_000, "ssrc": 4660,
             "name": "receiver-left", "packets": 88, "lost": 12,
             "loss_percent": 12.0, "jitter_rfc3550_us": 100.0,
             "owd_dev_ms": 2.0, "buffer_ms": 150.0, "target_ms": 150.0,
             "asrc_ratio": 1.0, "max_burst": 12},
            {"kind": "bucket", "t_mono_ns": 2_000_000_000, "ssrc": 4660,
             "name": "receiver-left", "packets": 100, "lost": 0,
             "loss_percent": 0.0, "jitter_rfc3550_us": 120.0,
             "owd_dev_ms": 3.0, "buffer_ms": 0.0, "target_ms": 150.0,
             "asrc_ratio": 1.0, "max_burst": 12, "underruns": 1},
            {"kind": "bucket", "t_mono_ns": 1_000_000_000, "ssrc": 22136,
             "name": "receiver-right", "packets": 100, "lost": 0,
             "loss_percent": 0.0, "jitter_rfc3550_us": 900.0,
             "owd_dev_ms": 40.0, "buffer_ms": 260.0, "target_ms": 275.0,
             "asrc_ratio": 1.002, "max_burst": 0},
            {"kind": "bucket", "t_mono_ns": 2_000_000_000, "ssrc": 22136,
             "name": "receiver-right", "packets": 100, "lost": 1,
             "loss_percent": 1.0, "jitter_rfc3550_us": 950.0,
             "owd_dev_ms": 45.0, "buffer_ms": 265.0, "target_ms": 275.0,
             "asrc_ratio": 1.003, "max_burst": 1},
            {"kind": "loss_burst", "type": "LOSS_BURST", "severity": "crit",
             "t_mono_ns": 1_000_000_000, "ssrc": 4660, "name": "receiver-left",
             "duration_ms": 120, "value": 12.0},
            {"kind": "underrun", "type": "UNDERRUN", "severity": "crit",
             "t_mono_ns": 2_000_000_000, "ssrc": 4660, "name": "receiver-left",
             "value": 1.0, "cause": {"type": "LOSS_BURST",
             "t_mono_ns": 1_000_000_000, "delta_ms": 1000}},
            {"kind": "stream_summary", "ssrc": 4660, "expected": 200,
             "received_unique": 188, "lost": 12},
        ]
        session.write_text("".join(json.dumps(item, sort_keys=True) + "\n" for item in records))
        for report in reports:
            run = subprocess.run([str(executable), "report", str(session), "-o", str(report)],
                                 capture_output=True, text=True)
            if run.returncode:
                print(run.stderr, file=sys.stderr)
                return 1
        html = reports[0] / "report.html"
        png = reports[0] / "timeline.png"
        if not html.is_file() or not png.is_file() or not png.read_bytes().startswith(b"\x89PNG"):
            print("report artifacts were not generated", file=sys.stderr)
            return 1
        page = html.read_text()
        required = ["Annotated anomaly timeline", "Summary metrics", "Loss",
                    "RFC 3550 jitter", "OWD deviation", "Buffer occupancy versus target",
                    "ASRC ratio", "0x00001234 receiver-left", "0x00005678 receiver-right",
                    "275.000000", "45.000000", "1.003000", "UNDERRUN", "LOSS_BURST",
                    "probable cause: LOSS_BURST", "120 ms", "data:image/png;base64,"]
        if any(text not in page for text in required):
            print("report is missing acceptance annotations or summary", file=sys.stderr)
            return 1
        if page.count("0x00001234 receiver-left") < 6 or page.count(
                "0x00005678 receiver-right") < 6:
            print("per-stream metric legend is incomplete", file=sys.stderr)
            return 1
        if (html.read_bytes() != (reports[1] / "report.html").read_bytes() or
                png.read_bytes() != (reports[1] / "timeline.png").read_bytes()):
            print("equivalent reports are not byte-identical", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
