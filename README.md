# AudioScope

AudioScope is a real-time network audio analyzer for RTP streams. It captures packets live from an interface or replays a pcap file, computes per-stream health metrics — loss, reordering, RFC 3550 interarrival jitter, one-way-delay deviation — in one-second buckets, ingests playback telemetry from companion streaming receivers, and correlates network trouble with audible failures. Sessions render in a terminal dashboard while they run and export to a deterministic HTML/PNG report afterward.

![Annotated anomaly timeline](docs/timeline.png)

## Live dashboard

The FTXUI dashboard presents per-stream packet rate, bitrate, loss, burst length, RFC 3550 jitter,
one-way-delay deviation, receiver buffer health, and compact 60-second histories in one terminal
view.

![AudioScope live terminal dashboard](docs/tui-dashboard.png)

## Requirements

- macOS or Linux with libpcap
- CMake 3.22+ and a C++20 compiler
- [FTXUI](https://github.com/ArthurSonzogni/FTXUI) for the terminal dashboard (`brew install ftxui` on macOS; the distribution package or the v7.x tag on Linux)
- Python 3 for test capture generation, plus `matplotlib` and `pandas` for the offline report (`pip install -r report/requirements.txt`)

Live capture requires permission to open a capture device (`sudo` on macOS, or `cap_net_raw` on Linux). Replay mode and the full test suite need no privileges.

## Architecture

A capture thread (live interface or pcap replay) pushes raw packets through a bounded lock-free queue to the main thread, which owns all analysis state — one writer, no locks on the hot path, every queue overflow counted. The pipeline per packet: RTP parse → per-stream `StreamState` (sequence tracking, jitter, burst-loss accounting) → a unified ring of one-second `Timeline` buckets shared by every consumer.

A second socket ingests JSON stats datagrams from streaming receivers (buffer occupancy, resampler ratio, underruns, concealment), so network and playback telemetry land on the same timeline. Field names live in `common/stats_schema.h`, a single shared contract between producers and AudioScope.

Closed buckets feed the anomaly correlator: detectors for loss bursts, jitter spikes (against a per-stream rolling-median baseline), one-way-delay steps, underruns, concealment runs, clock anomalies, and silent streams. When a playback failure occurs, the correlator searches backward through recent network and clock events on the same SSRC — bounded by the receiver's buffer target plus two seconds — and labels the newest match as a probable cause. All state is bounded; a long session cannot grow memory without limit.

Everything the session produces streams to JSONL as it happens: buckets, anomalies (with their causal links), and stream summaries. The offline report is a pure function of that file — running it twice produces byte-identical artifacts.

## Usage

Live capture with the dashboard:

```sh
audioscope live -i en0 -o session.jsonl
```

Deterministic replay of a capture file:

```sh
audioscope live -r capture.pcap -o session.jsonl
```

Media RTP is expected on port 46000 and receiver stats on 46010 by default; override with `-p` and `--stats-port`, and set the RTP clock rate with `--clock-rate` (default 48000). `--no-tui` runs headless and prints capture counters on shutdown.

In the dashboard, press **q** to quit, **p** to pause, and **s** to write `snapshot.json`.

Afterward, generate the report:

```sh
audioscope report session.jsonl -o report/
```

This writes `report.html` — a self-contained page with the annotated anomaly timeline above, per-stream metric ranges, a summary table (total loss, jitter P50/P95/P99, mean time between underruns), a burst-length histogram, and the anomaly list with probable causes — plus `timeline.png` for embedding elsewhere.

## Try it without a network

`samples/session.jsonl` is a synthetic 60-second session with three receivers, periodic loss on one of them, and a correlated loss-burst → underrun anomaly pair. It renders the report shown at the top of this page:

```sh
build/audioscope report samples/session.jsonl -o /tmp/audioscope-report
open /tmp/audioscope-report/report.html
```

To exercise the full capture path instead, synthesize an RTP capture with known loss, reordering, and jitter, replay it through the analyzer, and report on the result — no privileges or live traffic required:

```sh
python3 tools/make_test_pcap.py /tmp/demo.pcap --packets 1000 --seed 7
build/audioscope live -r /tmp/demo.pcap -o /tmp/session.jsonl
build/audioscope report /tmp/session.jsonl -o /tmp/demo-report
```

Replay opens the same dashboard as live capture; add `--no-tui` to run headless.

## Build and test

```sh
cmake -S . -B build
cmake --build build -j
build/audioscope --help
```

The test suite synthesizes a golden pcap with known loss, reordering, duplication, and jitter, asserts the computed metrics against the generator's sidecar, and exercises the CLI, dashboard formatting, correlator, and report end to end:

```sh
ctest --test-dir build --output-on-failure
```

All translation units build with `-Wall -Wextra -Werror`.
