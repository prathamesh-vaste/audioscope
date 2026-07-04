// This module detects cross-layer AudioScope anomalies from canonically closed timeline buckets.
// It keeps five-minute baselines, stream state, causal candidates, and retained alerts bounded.
// All mutation occurs on the main thread so detection and cause selection remain deterministic.
#ifndef AUDIOSCOPE_SRC_CORRELATOR_H_
#define AUDIOSCOPE_SRC_CORRELATOR_H_

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "timeline.h"

namespace audioscope {

enum class AnomalyType {
  kLossBurst,
  kJitterSpike,
  kOwdStep,
  kUnderrun,
  kConcealmentRun,
  kClockAnomaly,
  kSilentStream,
};

struct AnomalyCause {
  AnomalyType type = AnomalyType::kLossBurst;
  std::int64_t t_mono_ns = 0;
  std::int64_t delta_ms = 0;
};

struct Anomaly {
  AnomalyType type = AnomalyType::kLossBurst;
  std::string severity;
  std::int64_t t_mono_ns = 0;
  std::uint32_t ssrc = 0;
  std::string name;
  double value = 0;
  std::uint64_t duration_ms = 0;
  std::optional<AnomalyCause> cause;
};

[[nodiscard]] std::string_view AnomalyTypeName(AnomalyType type) noexcept;
[[nodiscard]] std::string SerializeAnomaly(const Anomaly& anomaly);

class Correlator {
 public:
  static constexpr std::size_t kMaximumRetainedAnomalies = 4096;
  static constexpr std::size_t kMaximumStreams = 256;

  [[nodiscard]] std::vector<Anomaly> ProcessClosed(std::span<const Bucket> buckets,
                                                   std::int64_t close_time_ns);
  [[nodiscard]] std::vector<Anomaly> Anomalies() const;

 private:
  struct StreamState {
    std::deque<double> jitter_history;
    std::deque<Anomaly> causal_history;
    std::int64_t last_observed_ns = 0;
    std::int64_t last_packet_ns = 0;
    std::int64_t previous_offset_ns = 0;
    std::uint32_t ssrc = 0;
    std::string name;
    int owd_high_seconds = 0;
    std::uint64_t previous_max_burst = 0;
    bool has_offset = false;
    bool silent_reported = false;
  };

  StreamState& StateFor(const Bucket& bucket);
  void Retain(const Anomaly& anomaly);
  void RememberCause(StreamState& state, const Anomaly& anomaly);
  void LinkCause(const Bucket& bucket, const StreamState& state, Anomaly& anomaly) const;

  std::map<std::uint32_t, StreamState> streams_;
  std::deque<Anomaly> anomalies_;
};

}  // namespace audioscope

#endif  // AUDIOSCOPE_SRC_CORRELATOR_H_
