#!/usr/bin/env python3
"""End-to-end deterministic replay test for the AudioScope offline analyzer."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def run_once(executable: Path, capture: Path, output: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(executable), "live", "-r", str(capture), "-o", str(output)],
        check=False,
        capture_output=True,
        text=True,
    )


def fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 1


def main() -> int:
    if len(sys.argv) != 4:
        return fail("usage: test_cli.py AUDIOSCOPE GOLDEN.pcap GOLDEN.json")
    executable, capture, sidecar = map(Path, sys.argv[1:])
    truth = json.loads(sidecar.read_text(encoding="utf-8"))
    expected = truth["expected_metrics"]

    with tempfile.TemporaryDirectory() as directory:
        first_path = Path(directory) / "first.jsonl"
        second_path = Path(directory) / "second.jsonl"
        first = run_once(executable, capture, first_path)
        second = run_once(executable, capture, second_path)
        if first.returncode != 0 or second.returncode != 0:
            return fail(f"offline CLI failed:\n{first.stderr}{second.stderr}")
        required_stdout = [
            "SSRC 0x1A2B3C4D",
            f"expected={expected['expected']}",
            f"received={expected['received_unique']}",
            f"lost={expected['lost']}",
            f"reordered={expected['reordered']}",
            f"duplicates={expected['duplicates']}",
        ]
        if any(fragment not in first.stdout for fragment in required_stdout):
            return fail(f"stdout summary did not match ground truth:\n{first.stdout}")
        if first_path.read_bytes() != second_path.read_bytes():
            return fail("two identical replays produced different JSONL bytes")

        lines = first_path.read_text(encoding="utf-8").splitlines()
        if len(lines) != 1:
            return fail(f"expected one JSON object, found {len(lines)}")
        summary = json.loads(lines[0])
        for key in ("expected", "received_unique", "lost", "reordered", "duplicates"):
            if summary[key] != expected[key]:
                return fail(f"JSON field {key} differs from ground truth")
        expected_jitter = expected["jitter_rfc3550_us"]
        if abs(summary["jitter_rfc3550_us"] - expected_jitter) / expected_jitter > 0.05:
            return fail("JSON jitter differs from ground truth by more than 5 percent")

        for invalid_rate in ("0", "not-a-rate", "4294967296"):
            invalid = subprocess.run(
                [str(executable), "live", "-r", str(capture), "-o", str(second_path),
                 "--clock-rate", invalid_rate],
                check=False,
                capture_output=True,
                text=True,
            )
            if invalid.returncode == 0:
                return fail(f"CLI accepted invalid RTP clock rate {invalid_rate!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
