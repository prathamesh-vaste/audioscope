// This module renders the essential AudioScope dashboard with FTXUI at roughly four frames per
// second. Its callbacks run on the main thread, preserving single-writer ownership of metrics and
// timeline state. Pause freezes presentation only; ingestion ticks and clean key-driven shutdown
// continue.
#ifndef AUDIOSCOPE_SRC_TUI_H_
#define AUDIOSCOPE_SRC_TUI_H_

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "capture.h"
#include "correlator.h"
#include "timeline.h"

namespace audioscope {

struct DashboardModel {
  std::string source;
  std::int64_t elapsed_seconds = 0;
  std::size_t stream_count = 0;
  CaptureCounters capture{};
  std::uint64_t stats_queue_drops = 0;
  std::uint64_t malformed_stats = 0;
  std::vector<Bucket> buckets;
  std::vector<Anomaly> anomalies;
};

using ModelCallback = std::function<DashboardModel()>;
using TickCallback = std::function<void()>;
using SnapshotCallback = std::function<void()>;

void RunDashboard(const ModelCallback& model, const TickCallback& tick,
                  const SnapshotCallback& snapshot);

}  // namespace audioscope

#endif  // AUDIOSCOPE_SRC_TUI_H_
