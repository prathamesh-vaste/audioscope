#include "timeline.h"

#include <algorithm>
#include <sstream>
#include <stdexcept>
#include <tuple>

#include "third_party/json.hpp"

namespace audioscope {
namespace {
std::uint64_t Delta(std::uint64_t value, std::uint64_t previous) {
  return value >= previous ? value - previous : value;
}

nlohmann::json ToJson(const Bucket& b) {
  return {{"kind", "bucket"},
          {"t_mono_ns", b.t_mono_ns},
          {"ssrc", b.ssrc},
          {"name", b.name},
          {"packets", b.packets},
          {"packet_rate", b.packet_rate},
          {"bitrate_bps", b.bitrate_bps},
          {"lost", b.lost},
          {"loss_percent", b.loss_percent},
          {"reordered", b.reordered},
          {"duplicates", b.duplicates},
          {"max_burst", b.max_burst},
          {"jitter_rfc3550_us", b.jitter_us},
          {"owd_dev_ms", b.owd_deviation_ms},
          {"buffer_ms", b.buffer_ms},
          {"target_ms", b.target_ms},
          {"concealed_frames", b.concealed_delta},
          {"underruns", b.underruns_delta},
          {"clock_offset_ns", b.clock_offset_ns},
          {"clock_drift_ppb", b.drift_ppb},
          {"sync_rtt_us", b.sync_rtt_us},
          {"sync_ok", b.sync_ok},
          {"asrc_ratio", b.asrc_ratio},
          {"play_err_us", b.play_err_us}};
}

bool CanonicalLess(const Bucket& left, const Bucket& right) {
  return std::tie(left.t_mono_ns, left.ssrc, left.name) <
         std::tie(right.t_mono_ns, right.ssrc, right.name);
}
}  // namespace

std::string SerializeBucket(const Bucket& bucket) { return ToJson(bucket).dump(); }

Timeline::Timeline(std::size_t capacity) : capacity_(capacity) {
  if (capacity == 0) throw std::invalid_argument("timeline capacity must be nonzero");
}

Bucket& Timeline::FindOrCreate(std::int64_t second_ns, std::uint32_t ssrc,
                               const std::string& name) {
  for (auto it = buckets_.rbegin(); it != buckets_.rend(); ++it) {
    if (it->t_mono_ns < second_ns) break;
    if (it->t_mono_ns == second_ns && it->ssrc == ssrc &&
        (it->name == name || it->name.empty() || name.empty())) {
      if (!name.empty()) it->name = name;
      return *it;
    }
  }
  buckets_.push_back(Bucket{.t_mono_ns = second_ns, .ssrc = ssrc, .name = name});
  Trim(ssrc, name);
  return buckets_.back();
}

void Timeline::Trim(std::uint32_t ssrc, const std::string& name) {
  static_cast<void>(name);
  std::size_t count = 0;
  for (const auto& bucket : buckets_) {
    if (bucket.ssrc == ssrc) ++count;
  }
  while (count > capacity_) {
    const auto found = std::find_if(buckets_.begin(), buckets_.end(),
                                    [&](const Bucket& bucket) { return bucket.ssrc == ssrc; });
    if (found == buckets_.end()) break;
    buckets_.erase(found);
    --count;
  }
}

void Timeline::ObserveStream(std::int64_t time_ns, const StreamMetrics& metrics) {
  const auto second = time_ns / 1'000'000'000 * 1'000'000'000;
  auto& bucket = FindOrCreate(second, metrics.ssrc, "");
  if (!stream_seconds_.contains(metrics.ssrc)) {
    stream_seconds_[metrics.ssrc] = second;
  } else if (stream_seconds_[metrics.ssrc] != second) {
    previous_streams_[metrics.ssrc] = latest_streams_[metrics.ssrc];
    stream_seconds_[metrics.ssrc] = second;
  }
  const StreamMetrics previous = previous_streams_[metrics.ssrc];
  bucket.packets = Delta(metrics.received_unique, previous.received_unique);
  const auto expected_delta = Delta(metrics.expected, previous.expected);
  bucket.lost = expected_delta > bucket.packets ? expected_delta - bucket.packets : 0;
  bucket.reordered = Delta(metrics.reordered, previous.reordered);
  bucket.duplicates = Delta(metrics.duplicates, previous.duplicates);
  bucket.packet_rate = static_cast<double>(bucket.packets);
  bucket.bitrate_bps =
      static_cast<double>(Delta(metrics.payload_bytes, previous.payload_bytes)) * 8;
  const auto expected = bucket.packets + bucket.lost;
  bucket.loss_percent = expected ? 100.0 * bucket.lost / expected : 0;
  bucket.max_burst = metrics.bursts.max_length;
  bucket.jitter_us = metrics.jitter_us;
  bucket.owd_deviation_ms = metrics.has_owd ? metrics.owd_deviation_ms : 0;
  latest_streams_[metrics.ssrc] = metrics;
}

void Timeline::ObserveStats(std::int64_t time_ns, const ReceiverStats& stats) {
  const auto second = time_ns / 1'000'000'000 * 1'000'000'000;
  auto& bucket = FindOrCreate(second, stats.ssrc, stats.name);
  const auto key = std::make_pair(stats.name, stats.ssrc);
  const auto found = previous_stats_.find(key);
  if (found != previous_stats_.end()) {
    bucket.concealed_delta = Delta(stats.concealed_frames, found->second.concealed_frames);
    bucket.underruns_delta = Delta(stats.underruns, found->second.underruns);
    if (!latest_streams_.contains(stats.ssrc)) {
      bucket.packets = Delta(stats.rx_pkts, found->second.rx_pkts);
      bucket.packet_rate = static_cast<double>(bucket.packets);
      bucket.lost = Delta(stats.lost, found->second.lost);
      bucket.reordered = Delta(stats.reordered, found->second.reordered);
      bucket.duplicates = Delta(stats.duplicates, found->second.duplicates);
      const auto expected = bucket.packets + bucket.lost;
      bucket.loss_percent = expected ? 100.0 * bucket.lost / expected : 0;
      bucket.jitter_us = stats.jitter_us;
    }
  }
  bucket.buffer_ms = stats.buffer_ms;
  bucket.target_ms = stats.target_ms;
  bucket.clock_offset_ns = stats.clock_offset_ns;
  bucket.drift_ppb = stats.clock_drift_ppb;
  bucket.sync_rtt_us = stats.sync_rtt_us;
  bucket.sync_ok = stats.sync_ok;
  bucket.asrc_ratio = stats.asrc_ratio;
  bucket.play_err_us = stats.play_err_us;
  previous_stats_[key] = stats;
}

std::vector<Bucket> Timeline::Buckets() const {
  std::vector<Bucket> result{buckets_.begin(), buckets_.end()};
  std::sort(result.begin(), result.end(), CanonicalLess);
  return result;
}

std::vector<Bucket> Timeline::BucketsInRange(std::int64_t begin_ns, std::int64_t end_ns) const {
  std::vector<Bucket> result;
  for (const auto& bucket : buckets_) {
    if (bucket.t_mono_ns >= begin_ns && bucket.t_mono_ns < end_ns) result.push_back(bucket);
  }
  std::sort(result.begin(), result.end(), CanonicalLess);
  return result;
}

std::string Timeline::SerializeBuckets() const {
  std::ostringstream output;
  for (const auto& bucket : Buckets()) output << SerializeBucket(bucket) << '\n';
  return output.str();
}

std::string Timeline::SerializeSnapshot() const {
  nlohmann::json snapshot = nlohmann::json::array();
  for (const auto& bucket : Buckets()) snapshot.push_back(ToJson(bucket));
  return snapshot.dump(2) + "\n";
}

}  // namespace audioscope
