// This module owns the metric state for every SSRC observed in a capture.
// Packet parsing remains outside the table, leaving it responsible only for
// stream registration and single-writer metric updates. Stable ordered
// iteration makes summaries and JSONL output deterministic.
#ifndef AUDIOSCOPE_SRC_STREAM_TABLE_H_
#define AUDIOSCOPE_SRC_STREAM_TABLE_H_

#include <cstdint>
#include <map>
#include <vector>

#include "rtp_parser.h"
#include "stream_state.h"

namespace audioscope {

class StreamTable {
 public:
  explicit StreamTable(std::uint32_t clock_rate_hz = 48'000);

  void AddPacket(const RtpPacket& packet, std::int64_t arrival_ns);
  [[nodiscard]] std::vector<StreamMetrics> Metrics() const;

 private:
  std::uint32_t clock_rate_hz_;
  std::map<std::uint32_t, StreamState> streams_;
};

}  // namespace audioscope

#endif  // AUDIOSCOPE_SRC_STREAM_TABLE_H_
