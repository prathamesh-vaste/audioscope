// This module parses RTP carried by Ethernet, IPv4, and UDP without retaining
// packet storage. It accepts ordinary RTP and recognizes SyncStream's fixed
// RTP-prime extension when present. Invalid or truncated frames are rejected
// without throwing across the packet-processing boundary.
#ifndef AUDIOSCOPE_SRC_RTP_PARSER_H_
#define AUDIOSCOPE_SRC_RTP_PARSER_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace audioscope {

struct RtpPacket {
  bool marker = false;
  std::uint8_t payload_type = 0;
  std::uint16_t sequence = 0;
  std::uint32_t timestamp = 0;
  std::uint32_t ssrc = 0;
  std::size_t payload_size = 0;
  std::optional<std::uint64_t> sender_mono_ns;
  std::optional<std::uint32_t> frame_samples;
  std::optional<std::uint8_t> codec;
  std::optional<std::uint8_t> channels;
};

class RtpParser {
 public:
  [[nodiscard]] static std::optional<RtpPacket> ParseEthernet(
      std::span<const std::byte> frame) noexcept;
  [[nodiscard]] static std::optional<RtpPacket> ParseRtp(
      std::span<const std::byte> datagram) noexcept;
};

}  // namespace audioscope

#endif  // AUDIOSCOPE_SRC_RTP_PARSER_H_
