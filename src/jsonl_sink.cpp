#include "jsonl_sink.h"

#include <fstream>
#include <stdexcept>

#include "third_party/json.hpp"

namespace audioscope {
namespace {

nlohmann::json SummaryJson(const StreamMetrics& metrics) {
  return {{"kind", "stream_summary"},
          {"ssrc", metrics.ssrc},
          {"expected", metrics.expected},
          {"received_unique", metrics.received_unique},
          {"lost", metrics.lost},
          {"reordered", metrics.reordered},
          {"duplicates", metrics.duplicates},
          {"payload_bytes", metrics.payload_bytes},
          {"jitter_rfc3550_us", metrics.jitter_us},
          {"packet_rate", metrics.packet_rate},
          {"bitrate_bps", metrics.bitrate_bps},
          {"owd_dev_ms",
           metrics.has_owd ? nlohmann::json(metrics.owd_deviation_ms) : nlohmann::json(nullptr)},
          {"bursts",
           {{"count", metrics.bursts.count},
            {"mean_length", metrics.bursts.mean_length},
            {"max_length", metrics.bursts.max_length},
            {"histogram", metrics.bursts.histogram}}}};
}

void Flush(std::ofstream& output) {
  output.flush();
  if (!output) throw std::runtime_error("could not write JSONL output");
}

}  // namespace

void WriteJsonl(const std::filesystem::path& path, std::span<const StreamMetrics> streams,
                std::string_view prefix) {
  std::ofstream output(path);
  if (!output) {
    throw std::runtime_error("could not open JSONL output: " + path.string());
  }
  output << prefix;
  for (const auto& metrics : streams) output << SummaryJson(metrics).dump() << '\n';
}

LiveJsonlSink::LiveJsonlSink(const std::filesystem::path& path) : output_(path) {
  if (!output_) throw std::runtime_error("could not open JSONL output: " + path.string());
}

void LiveJsonlSink::WriteBuckets(std::span<const Bucket> buckets) {
  for (const auto& bucket : buckets) output_ << SerializeBucket(bucket) << '\n';
  Flush(output_);
}

void LiveJsonlSink::WriteAnomalies(std::span<const Anomaly> anomalies) {
  for (const auto& anomaly : anomalies) output_ << SerializeAnomaly(anomaly) << '\n';
  Flush(output_);
}

void LiveJsonlSink::WriteSummaries(std::span<const StreamMetrics> streams) {
  for (const auto& stream : streams) output_ << SummaryJson(stream).dump() << '\n';
  Flush(output_);
}

}  // namespace audioscope
