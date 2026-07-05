#include <array>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>

#include "capture.h"
#include "rtp_parser.h"
#include "stream_state.h"
#include "third_party/json.hpp"

namespace {

using Json = nlohmann::json;

int Fail(const std::string& message) {
  std::cerr << message << '\n';
  return 1;
}

audioscope::RtpPacket Packet(std::uint16_t sequence, std::uint32_t timestamp,
                             std::uint32_t ssrc = 1) {
  return audioscope::RtpPacket{
      .payload_type = 96,
      .sequence = sequence,
      .timestamp = timestamp,
      .ssrc = ssrc,
      .payload_size = 160,
  };
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 3) {
    return Fail("usage: test_metrics CAPTURE.pcap GROUND_TRUTH.json");
  }

  std::ifstream sidecar(argv[2]);
  if (!sidecar) {
    return Fail("could not open ground-truth sidecar");
  }
  const Json truth = Json::parse(sidecar);

  audioscope::StreamState stream;
  std::size_t parsed_packets = 0;
  audioscope::OfflineCapture capture(argv[1]);
  capture.ForEachPacket([&](std::int64_t arrival_ns, std::span<const std::byte> frame) {
    const auto packet = audioscope::RtpParser::ParseEthernet(frame);
    if (!packet) {
      throw std::runtime_error("golden packet did not parse as RTP");
    }
    stream.AddPacket(*packet, arrival_ns);
    ++parsed_packets;
  });

  const auto metrics = stream.Metrics();
  const auto& expected = truth.at("expected_metrics");
  if (parsed_packets != truth.at("capture_records").get<std::size_t>()) {
    return Fail("capture record count mismatch");
  }
  if (metrics.expected != expected.at("expected").get<std::uint64_t>() ||
      metrics.received_unique != expected.at("received_unique").get<std::uint64_t>() ||
      metrics.lost != expected.at("lost").get<std::uint64_t>() ||
      metrics.reordered != expected.at("reordered").get<std::uint64_t>() ||
      metrics.duplicates != expected.at("duplicates").get<std::uint64_t>()) {
    return Fail("sequence metrics differ from ground truth");
  }

  const double expected_jitter = expected.at("jitter_rfc3550_us").get<double>();
  const double relative_error = std::abs(metrics.jitter_us - expected_jitter) / expected_jitter;
  if (relative_error > 0.05) {
    return Fail("RFC 3550 jitter differs from ground truth by more than 5 percent");
  }
  if (metrics.ssrc != truth.at("stream").at("ssrc").get<std::uint32_t>() ||
      metrics.payload_bytes != parsed_packets * 160) {
    return Fail("stream identity or payload accounting mismatch");
  }

  const std::array<std::byte, 16> plain_rtp = {
      std::byte{0x80}, std::byte{0x60}, std::byte{0xFF}, std::byte{0xFE},
      std::byte{0x00}, std::byte{0x00}, std::byte{0x01}, std::byte{0xE0},
      std::byte{0x01}, std::byte{0x02}, std::byte{0x03}, std::byte{0x04},
      std::byte{0xDE}, std::byte{0xAD}, std::byte{0xBE}, std::byte{0xEF},
  };
  const auto plain = audioscope::RtpParser::ParseRtp(plain_rtp);
  if (!plain || plain->payload_type != 96 || plain->sequence != 0xFFFE || plain->timestamp != 480 ||
      plain->ssrc != 0x01020304 || plain->payload_size != 4 || plain->sender_mono_ns) {
    return Fail("plain RTP compatibility check failed");
  }

  audioscope::StreamState wrapped;
  wrapped.AddPacket(Packet(0xFFFE, 0), 0);
  wrapped.AddPacket(Packet(0xFFFF, 480), 10'000'000);
  wrapped.AddPacket(Packet(0x0000, 960), 20'000'000);
  wrapped.AddPacket(Packet(0x0002, 1920), 40'000'000);
  wrapped.AddPacket(Packet(0x0001, 1440), 30'000'000);
  wrapped.AddPacket(Packet(0x0001, 1440), 30'000'000);
  const auto wrapped_metrics = wrapped.Metrics();
  if (wrapped_metrics.expected != 5 || wrapped_metrics.received_unique != 5 ||
      wrapped_metrics.lost != 0 || wrapped_metrics.reordered != 1 ||
      wrapped_metrics.duplicates != 1) {
    return Fail("sequence wrap, reorder, or duplicate accounting failed");
  }

  audioscope::StreamState burst;
  burst.AddPacket(Packet(10, 0), 0);
  burst.AddPacket(Packet(13, 1440), 30'000'000);
  const auto burst_metrics = burst.Metrics();
  if (burst_metrics.lost != 2 || burst_metrics.bursts.count != 1 ||
      burst_metrics.bursts.mean_length != 2.0 || burst_metrics.bursts.max_length != 2 ||
      burst_metrics.bursts.histogram[1] != 1) {
    return Fail("loss-burst structure accounting failed");
  }

  return 0;
}
