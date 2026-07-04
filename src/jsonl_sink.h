// This module writes deterministic JSONL records for offline and live AudioScope sessions.
// The live sink flushes each main-thread bucket batch so closed buckets survive orderly failure.
// Stream summaries remain deterministic and may be appended during clean shutdown.
#ifndef AUDIOSCOPE_SRC_JSONL_SINK_H_
#define AUDIOSCOPE_SRC_JSONL_SINK_H_

#include <filesystem>
#include <fstream>
#include <span>
#include <string_view>

#include "correlator.h"
#include "stream_state.h"
#include "timeline.h"

namespace audioscope {

void WriteJsonl(const std::filesystem::path& path, std::span<const StreamMetrics> streams,
                std::string_view prefix = {});

class LiveJsonlSink {
 public:
  explicit LiveJsonlSink(const std::filesystem::path& path);
  void WriteBuckets(std::span<const Bucket> buckets);
  void WriteAnomalies(std::span<const Anomaly> anomalies);
  void WriteSummaries(std::span<const StreamMetrics> streams);

 private:
  std::ofstream output_;
};

}  // namespace audioscope

#endif  // AUDIOSCOPE_SRC_JSONL_SINK_H_
