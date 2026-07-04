// This module owns bounded one-second dashboard history on the main thread. It converts cumulative
// network and receiver counters into deterministic per-bucket deltas and retains at most one hour.
// Serialization order is stable for JSONL output and user-requested snapshots.
#ifndef AUDIOSCOPE_SRC_TIMELINE_H_
#define AUDIOSCOPE_SRC_TIMELINE_H_

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <vector>

#include "stats_ingest.h"
#include "stream_state.h"

namespace audioscope {

struct Bucket {
  std::int64_t t_mono_ns = 0;
  std::uint32_t ssrc = 0;
  std::string name;
  std::uint64_t packets = 0;
  double packet_rate = 0;
  double bitrate_bps = 0;
  std::uint64_t lost = 0;
  double loss_percent = 0;
  std::uint64_t reordered = 0;
  std::uint64_t duplicates = 0;
  std::uint64_t max_burst = 0;
  double jitter_us = 0;
  double owd_deviation_ms = 0;
  double buffer_ms = 0;
  double target_ms = 0;
  std::uint64_t concealed_delta = 0;
  std::uint64_t underruns_delta = 0;
  std::int64_t clock_offset_ns = 0;
  double drift_ppb = 0;
  double sync_rtt_us = 0;
  bool sync_ok = false;
  double asrc_ratio = 1;
  double play_err_us = 0;
};

[[nodiscard]] std::string SerializeBucket(const Bucket& bucket);

class Timeline {
 public:
  explicit Timeline(std::size_t capacity = 3600);
  void ObserveStream(std::int64_t time_ns, const StreamMetrics& metrics);
  void ObserveStats(std::int64_t time_ns, const ReceiverStats& stats);
  [[nodiscard]] std::vector<Bucket> Buckets() const;
  [[nodiscard]] std::vector<Bucket> BucketsInRange(std::int64_t begin_ns,
                                                   std::int64_t end_ns) const;
  [[nodiscard]] std::string SerializeBuckets() const;
  [[nodiscard]] std::string SerializeSnapshot() const;

 private:
  Bucket& FindOrCreate(std::int64_t second_ns, std::uint32_t ssrc, const std::string& name);
  void Trim(std::uint32_t ssrc, const std::string& name);
  std::size_t capacity_;
  std::deque<Bucket> buckets_;
  std::map<std::uint32_t, StreamMetrics> previous_streams_;
  std::map<std::uint32_t, StreamMetrics> latest_streams_;
  std::map<std::uint32_t, std::int64_t> stream_seconds_;
  std::map<std::pair<std::string, std::uint32_t>, ReceiverStats> previous_stats_;
};

}  // namespace audioscope

#endif  // AUDIOSCOPE_SRC_TIMELINE_H_
