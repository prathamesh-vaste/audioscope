#include "rtp_parser.h"

namespace audioscope {
namespace {

template <typename Integer>
std::optional<Integer> ReadBigEndian(std::span<const std::byte> bytes,
                                     std::size_t offset) noexcept {
  if (offset > bytes.size() || bytes.size() - offset < sizeof(Integer)) {
    return std::nullopt;
  }
  Integer value = 0;
  for (std::size_t index = 0; index < sizeof(Integer); ++index) {
    value =
        static_cast<Integer>((value << 8) | std::to_integer<std::uint8_t>(bytes[offset + index]));
  }
  return value;
}

}  // namespace

std::optional<RtpPacket> RtpParser::ParseEthernet(std::span<const std::byte> frame) noexcept {
  constexpr std::size_t kEthernetSize = 14;
  if (frame.size() < kEthernetSize + 20 || ReadBigEndian<std::uint16_t>(frame, 12) != 0x0800) {
    return std::nullopt;
  }
  const auto version_and_length = std::to_integer<std::uint8_t>(frame[kEthernetSize]);
  const std::size_t ip_header_size = (version_and_length & 0x0FU) * 4U;
  if ((version_and_length >> 4U) != 4 || ip_header_size < 20 ||
      frame.size() < kEthernetSize + ip_header_size + 8 ||
      std::to_integer<std::uint8_t>(frame[kEthernetSize + 9]) != 17) {
    return std::nullopt;
  }
  const auto fragment = ReadBigEndian<std::uint16_t>(frame, kEthernetSize + 6);
  if (!fragment || (*fragment & 0x3FFFU) != 0) {
    return std::nullopt;
  }

  const std::size_t udp_offset = kEthernetSize + ip_header_size;
  const auto udp_length = ReadBigEndian<std::uint16_t>(frame, udp_offset + 4);
  if (!udp_length || *udp_length < 8 || frame.size() - udp_offset < *udp_length) {
    return std::nullopt;
  }
  return ParseRtp(frame.subspan(udp_offset + 8, *udp_length - 8));
}

std::optional<RtpPacket> RtpParser::ParseRtp(std::span<const std::byte> datagram) noexcept {
  constexpr std::size_t kBaseHeaderSize = 12;
  if (datagram.size() < kBaseHeaderSize) {
    return std::nullopt;
  }
  const auto first = std::to_integer<std::uint8_t>(datagram[0]);
  const auto second = std::to_integer<std::uint8_t>(datagram[1]);
  if ((first >> 6U) != 2) {
    return std::nullopt;
  }
  const bool padding = (first & 0x20U) != 0;
  const bool extension = (first & 0x10U) != 0;
  const std::size_t csrc_count = first & 0x0FU;
  std::size_t payload_offset = kBaseHeaderSize + csrc_count * 4;
  if (payload_offset > datagram.size()) {
    return std::nullopt;
  }

  RtpPacket packet{
      .marker = (second & 0x80U) != 0,
      .payload_type = static_cast<std::uint8_t>(second & 0x7FU),
      .sequence = ReadBigEndian<std::uint16_t>(datagram, 2).value_or(0),
      .timestamp = ReadBigEndian<std::uint32_t>(datagram, 4).value_or(0),
      .ssrc = ReadBigEndian<std::uint32_t>(datagram, 8).value_or(0),
  };

  if (extension) {
    const auto extension_id = ReadBigEndian<std::uint16_t>(datagram, payload_offset);
    const auto extension_words = ReadBigEndian<std::uint16_t>(datagram, payload_offset + 2);
    if (!extension_id || !extension_words) {
      return std::nullopt;
    }
    const std::size_t extension_size = static_cast<std::size_t>(*extension_words) * 4;
    if (payload_offset > datagram.size() || datagram.size() - payload_offset < 4 + extension_size) {
      return std::nullopt;
    }
    if (*extension_id == 0xBEDE && extension_size >= 16) {
      packet.sender_mono_ns = ReadBigEndian<std::uint64_t>(datagram, payload_offset + 4);
      packet.frame_samples = ReadBigEndian<std::uint32_t>(datagram, payload_offset + 12);
      packet.codec = std::to_integer<std::uint8_t>(datagram[payload_offset + 16]);
      packet.channels = std::to_integer<std::uint8_t>(datagram[payload_offset + 17]);
    }
    payload_offset += 4 + extension_size;
  }

  std::size_t payload_end = datagram.size();
  if (padding) {
    const std::size_t padding_size = std::to_integer<std::uint8_t>(datagram.back());
    if (padding_size == 0 || padding_size > payload_end - payload_offset) {
      return std::nullopt;
    }
    payload_end -= padding_size;
  }
  if (payload_offset > payload_end) {
    return std::nullopt;
  }
  packet.payload_size = payload_end - payload_offset;
  return packet;
}

}  // namespace audioscope
