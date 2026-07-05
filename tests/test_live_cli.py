#!/usr/bin/env python3
"""Verify deterministic live-mode replay buckets through the real CLI."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> int:
    executable, capture = Path(sys.argv[1]), Path(sys.argv[2])
    with tempfile.TemporaryDirectory() as directory:
        outputs = [Path(directory) / "one.jsonl", Path(directory) / "two.jsonl"]
        runs = []
        for output in outputs:
            run = subprocess.run([str(executable), "live", "-r", str(capture), "-o",
                                  str(output), "--no-tui"], capture_output=True, text=True)
            if run.returncode:
                print(run.stderr, file=sys.stderr)
                return 1
            runs.append(run)
        if outputs[0].read_bytes() != outputs[1].read_bytes():
            print("M2 replay JSONL is not byte-identical", file=sys.stderr)
            return 1
        records = [json.loads(line) for line in outputs[0].read_text().splitlines()]
        buckets = [record for record in records if record["kind"] == "bucket"]
        summaries = [record for record in records if record["kind"] == "stream_summary"]
        if not buckets or len(summaries) != 1:
            print("missing bucket or summary output", file=sys.stderr)
            return 1
        if not any(bucket["lost"] > 0 and bucket["loss_percent"] > 0 for bucket in buckets):
            print("replay dashboard model did not show injected loss within a bucket", file=sys.stderr)
            return 1
        invalid = subprocess.run([str(executable), "live", "-i", "missing-interface",
                                  "--no-tui"], capture_output=True, text=True)
        if invalid.returncode == 0 or "could not open interface" not in invalid.stderr:
            print("invalid interface did not fail usefully", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
