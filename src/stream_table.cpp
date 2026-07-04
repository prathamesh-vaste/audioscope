#include "stream_table.h"

#include <stdexcept>

namespace audioscope {

StreamTable::StreamTable(std::uint32_t clock_rate_hz) : clock_rate_hz_(clock_rate_hz) {
  if (clock_rate_hz == 0) {
    throw std::invalid_argument("RTP clock rate must be nonzero");
  }
}

void StreamTable::AddPacket(const RtpPacket& packet, std::int64_t arrival_ns) {
  streams_.try_emplace(packet.ssrc, clock_rate_hz_).first->second.AddPacket(packet, arrival_ns);
}

std::vector<StreamMetrics> StreamTable::Metrics() const {
  std::vector<StreamMetrics> metrics;
  metrics.reserve(streams_.size());
  for (const auto& [ssrc, stream] : streams_) {
    static_cast<void>(ssrc);
    metrics.push_back(stream.Metrics());
  }
  return metrics;
}

}  // namespace audioscope
