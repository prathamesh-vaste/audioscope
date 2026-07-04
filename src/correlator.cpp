#include "correlator.h"

#include <algorithm>
#include <cmath>
#include <limits>

#include "third_party/json.hpp"

namespace audioscope {
namespace {

constexpr std::int64_t kSecondNs = 1'000'000'000;
constexpr std::int64_t kCausalRetentionNs = 302 * kSecondNs;

std::string_view AnomalyKind(AnomalyType type) {
  switch (type) {
    case AnomalyType::kLossBurst:
      return "loss_burst";
    case AnomalyType::kJitterSpike:
      return "jitter_spike";
    case AnomalyType::kOwdStep:
      return "owd_step";
    case AnomalyType::kUnderrun:
      return "underrun";
    case AnomalyType::kConcealmentRun:
      return "concealment_run";
    case AnomalyType::kClockAnomaly:
      return "clock_anomaly";
    case AnomalyType::kSilentStream:
      return "silent_stream";
  }
  return "unknown";
}

double Median(const std::deque<double>& values) {
  std::vector<double> sorted(values.begin(), values.end());
  const auto middle = sorted.begin() + static_cast<std::ptrdiff_t>(sorted.size() / 2);
  std::nth_element(sorted.begin(), middle, sorted.end());
  if (sorted.size() % 2 != 0) return *middle;
  const auto lower = std::max_element(sorted.begin(), middle);
  return (*lower + *middle) / 2.0;
}

}  // namespace

std::string_view AnomalyTypeName(AnomalyType type) noexcept {
  switch (type) {
    case AnomalyType::kLossBurst:
      return "LOSS_BURST";
    case AnomalyType::kJitterSpike:
      return "JITTER_SPIKE";
    case AnomalyType::kOwdStep:
      return "OWD_STEP";
    case AnomalyType::kUnderrun:
      return "UNDERRUN";
    case AnomalyType::kConcealmentRun:
      return "CONCEALMENT_RUN";
    case AnomalyType::kClockAnomaly:
      return "CLOCK_ANOMALY";
    case AnomalyType::kSilentStream:
      return "SILENT_STREAM";
  }
  return "UNKNOWN";
}

std::string SerializeAnomaly(const Anomaly& anomaly) {
  nlohmann::json record = {{"kind", AnomalyKind(anomaly.type)},
                           {"type", AnomalyTypeName(anomaly.type)},
                           {"severity", anomaly.severity},
                           {"t_mono_ns", anomaly.t_mono_ns},
                           {"ssrc", anomaly.ssrc},
                           {"name", anomaly.name},
                           {"value", anomaly.value},
                           {"duration_ms", anomaly.duration_ms}};
  if (anomaly.cause) {
    record["cause"] = {{"type", AnomalyTypeName(anomaly.cause->type)},
                       {"t_mono_ns", anomaly.cause->t_mono_ns},
                       {"delta_ms", anomaly.cause->delta_ms}};
  }
  return record.dump();
}

Correlator::StreamState& Correlator::StateFor(const Bucket& bucket) {
  if (!streams_.contains(bucket.ssrc) && streams_.size() >= kMaximumStreams) {
    const auto oldest =
        std::min_element(streams_.begin(), streams_.end(), [](const auto& left, const auto& right) {
          return left.second.last_observed_ns < right.second.last_observed_ns;
        });
    streams_.erase(oldest);
  }
  auto& state = streams_[bucket.ssrc];
  state.ssrc = bucket.ssrc;
  if (!bucket.name.empty()) state.name = bucket.name;
  state.last_observed_ns = bucket.t_mono_ns;
  return state;
}

void Correlator::Retain(const Anomaly& anomaly) {
  anomalies_.push_back(anomaly);
  if (anomalies_.size() > kMaximumRetainedAnomalies) anomalies_.pop_front();
}

void Correlator::RememberCause(StreamState& state, const Anomaly& anomaly) {
  state.causal_history.push_back(anomaly);
  while (!state.causal_history.empty() &&
         anomaly.t_mono_ns - state.causal_history.front().t_mono_ns > kCausalRetentionNs) {
    state.causal_history.pop_front();
  }
  constexpr std::size_t kMaximumCausesPerStream = 2048;
  if (state.causal_history.size() > kMaximumCausesPerStream) state.causal_history.pop_front();
}

void Correlator::LinkCause(const Bucket& bucket, const StreamState& state, Anomaly& anomaly) const {
  const auto lookback_ns =
      static_cast<std::int64_t>(bucket.target_ms * 1'000'000.0) + 2 * kSecondNs;
  for (auto it = state.causal_history.rbegin(); it != state.causal_history.rend(); ++it) {
    const auto delta = anomaly.t_mono_ns - it->t_mono_ns;
    if (delta < 0) continue;
    if (delta > lookback_ns) break;
    anomaly.cause =
        AnomalyCause{.type = it->type, .t_mono_ns = it->t_mono_ns, .delta_ms = delta / 1'000'000};
    return;
  }
}

std::vector<Anomaly> Correlator::ProcessClosed(std::span<const Bucket> buckets,
                                               std::int64_t close_time_ns) {
  std::vector<Anomaly> emitted;
  for (const auto& bucket : buckets) {
    auto& state = StateFor(bucket);
    if (bucket.packets > 0) {
      state.last_packet_ns = bucket.t_mono_ns;
      state.silent_reported = false;
    }
    auto network = [&](AnomalyType type, std::string severity, double value,
                       std::uint64_t duration_ms = 0) {
      Anomaly anomaly{.type = type,
                      .severity = std::move(severity),
                      .t_mono_ns = bucket.t_mono_ns,
                      .ssrc = bucket.ssrc,
                      .name = bucket.name,
                      .value = value,
                      .duration_ms = duration_ms};
      RememberCause(state, anomaly);
      Retain(anomaly);
      emitted.push_back(std::move(anomaly));
    };
    if ((bucket.max_burst >= 3 && bucket.max_burst > state.previous_max_burst) ||
        bucket.loss_percent >= 2.0) {
      network(AnomalyType::kLossBurst, bucket.max_burst >= 8 ? "crit" : "warn",
              static_cast<double>(bucket.max_burst), bucket.max_burst * 10);
    }
    state.previous_max_burst = std::max(state.previous_max_burst, bucket.max_burst);
    if (state.jitter_history.size() >= 5) {
      const double median = Median(state.jitter_history);
      if (median > 0 && bucket.jitter_us > 4 * median) {
        network(AnomalyType::kJitterSpike, "warn", bucket.jitter_us);
      }
    }
    state.jitter_history.push_back(bucket.jitter_us);
    if (state.jitter_history.size() > 300) state.jitter_history.pop_front();

    state.owd_high_seconds = bucket.owd_deviation_ms > 20 ? state.owd_high_seconds + 1 : 0;
    if (state.owd_high_seconds == 3) {
      network(AnomalyType::kOwdStep, "warn", bucket.owd_deviation_ms, 3000);
    }
    const bool offset_step = state.has_offset && std::llabs(bucket.clock_offset_ns -
                                                            state.previous_offset_ns) > 5'000'000;
    if (std::abs(bucket.drift_ppb) > 500'000 || offset_step) {
      network(AnomalyType::kClockAnomaly, "crit", bucket.drift_ppb);
    }
    state.previous_offset_ns = bucket.clock_offset_ns;
    state.has_offset = true;

    auto playback = [&](AnomalyType type, double value) {
      Anomaly anomaly{.type = type,
                      .severity = type == AnomalyType::kUnderrun ? "crit" : "warn",
                      .t_mono_ns = bucket.t_mono_ns,
                      .ssrc = bucket.ssrc,
                      .name = bucket.name,
                      .value = value};
      LinkCause(bucket, state, anomaly);
      Retain(anomaly);
      emitted.push_back(std::move(anomaly));
    };
    if (bucket.underruns_delta > 0) {
      playback(AnomalyType::kUnderrun, static_cast<double>(bucket.underruns_delta));
    }
    if (bucket.packets > 0 && static_cast<double>(bucket.concealed_delta) / bucket.packets > 0.05) {
      playback(AnomalyType::kConcealmentRun, static_cast<double>(bucket.concealed_delta));
    }
  }

  for (auto& [ssrc, state] : streams_) {
    static_cast<void>(ssrc);
    if (state.last_packet_ns != 0 && !state.silent_reported &&
        close_time_ns - state.last_packet_ns > 2 * kSecondNs) {
      Anomaly anomaly{.type = AnomalyType::kSilentStream,
                      .severity = "crit",
                      .t_mono_ns = close_time_ns,
                      .ssrc = state.ssrc,
                      .name = state.name};
      Retain(anomaly);
      emitted.push_back(std::move(anomaly));
      state.silent_reported = true;
    }
  }
  return emitted;
}

std::vector<Anomaly> Correlator::Anomalies() const {
  return {anomalies_.begin(), anomalies_.end()};
}

}  // namespace audioscope
