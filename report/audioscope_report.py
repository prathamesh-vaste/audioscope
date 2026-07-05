#!/usr/bin/env python3
"""Generate deterministic AudioScope artifacts: a matplotlib timeline PNG and HTML report."""

import argparse
import base64
import html
import json
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import pandas as pd

PALETTE = ["#2369be", "#cd4146", "#23915a", "#964bb4",
           "#e18719", "#1e9ba5", "#735f46", "#d75596"]
CRIT_COLOR, WARN_COLOR = "#be1e2d", "#e69114"
METRICS = [
    ("Loss", "%", ("loss_percent",)),
    ("RFC 3550 jitter", "µs", ("jitter_rfc3550_us",)),
    ("OWD deviation", "ms", ("owd_dev_ms",)),
    ("Buffer occupancy versus target", "ms", ("buffer_ms", "target_ms")),
    ("ASRC ratio", "ratio", ("asrc_ratio",)),
]
Y_LABELS = ["loss (%)", "jitter (µs)", "OWD dev (ms)", "buffer (ms)", "ratio"]
EVENT_KINDS = {"anomaly", "loss_burst", "jitter_spike", "owd_step", "underrun",
               "concealment_run", "clock_anomaly", "silent_stream"}
BUCKET_FIELDS = sorted({field for _, _, fields in METRICS for field in fields})


def load_session(path):
    records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    buckets = pd.DataFrame([item for item in records if item.get("kind") == "bucket"])
    if not buckets.empty:
        for column in ("t_mono_ns", "ssrc", "name", "lost", *BUCKET_FIELDS):
            if column not in buckets:
                buckets[column] = None
        buckets["name"] = buckets["name"].fillna("")
        for column in ("t_mono_ns", "ssrc", "lost"):
            buckets[column] = pd.to_numeric(buckets[column], errors="coerce").fillna(0).astype("int64")
        for column in BUCKET_FIELDS:
            buckets[column] = pd.to_numeric(buckets[column], errors="coerce").fillna(0.0)
        buckets = buckets.sort_values(["t_mono_ns", "ssrc", "name"], kind="mergesort")
    anomalies = sorted((item for item in records if item.get("kind") in EVENT_KINDS),
                       key=lambda item: (item.get("t_mono_ns", 0), item.get("ssrc", 0),
                                         item.get("name", ""), item.get("type", "")))
    return buckets, anomalies


def stream_label(ssrc, name):
    return f"0x{ssrc:08X} {name or '—'}"


def render_figure(grouped, anomalies, start_ns):
    fig, axes = plt.subplots(len(METRICS), 1, sharex=True, figsize=(12, 10), dpi=100)
    seconds = lambda t: (t - start_ns) / 1e9
    for axis, y_label, (metric, _, fields) in zip(axes, Y_LABELS, METRICS):
        axis.set_title(metric, loc="left", fontsize=10, fontweight="bold")
        axis.set_ylabel(y_label, fontsize=9)
        axis.grid(True, linewidth=0.4, alpha=0.5)
        axis.tick_params(labelsize=8)
        for stream_index, ((ssrc, name), stream) in enumerate(grouped.items()):
            color = PALETTE[stream_index % len(PALETTE)]
            for field in fields:
                thin = field == "target_ms"
                axis.plot(stream["t_mono_ns"].map(seconds), stream[field], color=color,
                          linewidth=0.9 if thin else 1.6, linestyle="--" if thin else "-",
                          label=None if thin or metric != "Loss" else stream_label(ssrc, name))
    for anomaly in anomalies:
        color = CRIT_COLOR if anomaly.get("severity") == "crit" else WARN_COLOR
        at = seconds(anomaly.get("t_mono_ns", 0))
        for axis in axes:
            axis.axvline(at, color=color, linewidth=1.1, alpha=0.85)
            if anomaly.get("duration_ms"):
                axis.axvspan(at, at + anomaly["duration_ms"] / 1e3, color=color, alpha=0.12)
        axes[0].annotate(anomaly.get("type", ""), xy=(at, 1.02), xycoords=("data", "axes fraction"),
                         fontsize=7, color=color, rotation=30, ha="left", va="bottom")
    axes[-1].set_xlabel("session time (s)", fontsize=9)
    handles, labels = axes[0].get_legend_handles_labels()
    handles.append(plt.Line2D([], [], color=CRIT_COLOR, linewidth=1.1))
    labels.append("crit anomaly")
    handles.append(plt.Line2D([], [], color=WARN_COLOR, linewidth=1.1))
    labels.append("warn anomaly")
    fig.legend(handles, labels, loc="upper center", ncol=min(4, len(labels)), fontsize=8,
               frameon=False, bbox_to_anchor=(0.5, 1.0))
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    return fig


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("session", type=Path)
    parser.add_argument("-o", "--output", required=True, type=Path)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    try:
        buckets, anomalies = load_session(args.session)
    except (OSError, json.JSONDecodeError) as error:
        parser.error(f"invalid session JSONL: {error}")
    if buckets.empty:
        parser.error("session contains no bucket records")

    grouped = {identity: stream for identity, stream in
               buckets.groupby(["ssrc", "name"], sort=True)}
    start_ns = min([int(buckets["t_mono_ns"].min())] +
                   [item.get("t_mono_ns", 0) for item in anomalies])
    fig = render_figure(grouped, anomalies, start_ns)
    png_path = args.output / "timeline.png"
    fig.savefig(png_path, metadata={"Software": "audioscope"})
    plt.close(fig)
    png = png_path.read_bytes()

    summary_rows = []
    for (ssrc, name), stream in grouped.items():
        jitter = stream["jitter_rfc3550_us"]
        quantiles = jitter.quantile([0.5, 0.95, 0.99]) if not jitter.empty else defaultdict(float)
        underrun_times = [item.get("t_mono_ns", 0) for item in anomalies
                          if item.get("ssrc") == ssrc and item.get("type") == "UNDERRUN"]
        gaps = [(b - a) / 1e9 for a, b in zip(underrun_times, underrun_times[1:])]
        mtbu = sum(gaps) / len(gaps) if gaps else 0.0
        summary_rows.append((ssrc, name, int(stream["lost"].sum()),
                             quantiles[0.5], quantiles[0.95], quantiles[0.99], mtbu))
    burst_lengths = [int(item.get("duration_ms", 0) / 10) for item in anomalies
                     if item.get("type") == "LOSS_BURST"]
    histogram = [sum(1 for length in burst_lengths if length == 1),
                 sum(1 for length in burst_lengths if length == 2),
                 sum(1 for length in burst_lengths if 3 <= length <= 4),
                 sum(1 for length in burst_lengths if 5 <= length <= 8),
                 sum(1 for length in burst_lengths if length > 8)]
    rows = "".join(f"<tr><td>0x{s:08X}</td><td>{html.escape(n or '—')}</td><td>{lost}</td>"
                   f"<td>{p50:.2f}</td><td>{p95:.2f}</td><td>{p99:.2f}</td><td>{mtbu:.2f}</td></tr>"
                   for s, n, lost, p50, p95, p99, mtbu in summary_rows)
    alerts = []
    for item in anomalies:
        cause = item.get("cause")
        cause_text = (f" → probable cause: {html.escape(cause['type'])}"
                      f" (Δ={cause['delta_ms']} ms)" if cause else "")
        duration = f" · {item['duration_ms']} ms" if item.get("duration_ms") else ""
        alerts.append(f"<li><b>{html.escape(item.get('severity', '').upper())} "
                      f"{html.escape(item.get('type', ''))}</b> · 0x{item.get('ssrc', 0):08X}"
                      f"{duration}{cause_text}</li>")
    range_rows = []
    for metric, unit, fields in METRICS:
        for (ssrc, name), stream in grouped.items():
            for field in fields:
                role = "target (dashed)" if field == "target_ms" else field
                range_rows.append(
                    f"<tr><td>{html.escape(metric)}</td><td>{html.escape(unit)}</td>"
                    f"<td>{stream_label(ssrc, name)}</td><td>{html.escape(role)}</td>"
                    f"<td>{stream[field].min():.6f} … {stream[field].max():.6f}</td></tr>")
    encoded = base64.b64encode(png).decode("ascii")
    page = f"""<!doctype html><html><head><meta charset="utf-8"><title>AudioScope report</title>
<style>body{{font:15px system-ui;margin:32px;color:#172033}}table{{border-collapse:collapse;width:100%}}
th,td{{padding:8px;border-bottom:1px solid #ccd2dc;text-align:right}}th:nth-child(-n+2),td:nth-child(-n+2){{text-align:left}}
img{{width:100%;border:1px solid #ccd2dc}}li{{margin:8px 0}}</style></head><body>
<h1>AudioScope session report</h1><h2>Annotated anomaly timeline</h2>
<img alt="loss, RFC 3550 jitter, OWD deviation, buffer occupancy versus target, ASRC ratio, and anomaly timeline" src="data:image/png;base64,{encoded}">
<h3>Per-stream metric ranges</h3><table><thead><tr><th>Metric</th><th>Unit</th>
<th>Stream</th><th>Series</th><th>Range</th></tr></thead><tbody>{''.join(range_rows)}</tbody></table>
<h2>Summary metrics</h2><table><thead><tr><th>SSRC</th><th>Receiver</th><th>Total loss</th>
<th>Jitter P50 µs</th><th>P95</th><th>P99</th><th>MTBU seconds</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Burst-length histogram</h2><p>[1, 2, 3–4, 5–8, &gt;8] = {histogram}</p>
<h2>Anomalies</h2><ul>{''.join(alerts) or '<li>None detected</li>'}</ul></body></html>"""
    html_path = args.output / "report.html"
    html_path.write_text(page)
    print(html_path)
    print(png_path)


if __name__ == "__main__":
    main()
