#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "rtp_parser.h"

namespace {

void Write16(std::vector<std::byte>& bytes, std::size_t offset, std::uint16_t value) {
  bytes[offset] = std::byte{static_cast<std::uint8_t>(value >> 8)};
  bytes[offset + 1] = std::byte{static_cast<std::uint8_t>(value)};
}

void Write32(std::vector<std::byte>& bytes, std::size_t offset, std::uint32_t value) {
  Write16(bytes, offset, static_cast<std::uint16_t>(value >> 16));
  Write16(bytes, offset + 2, static_cast<std::uint16_t>(value));
}

void Write64(std::vector<std::byte>& bytes, std::size_t offset, std::uint64_t value) {
  Write32(bytes, offset, static_cast<std::uint32_t>(value >> 32));
  Write32(bytes, offset + 4, static_cast<std::uint32_t>(value));
}

std::vector<std::byte> BaseRtp(std::uint8_t first = 0x80) {
  std::vector<std::byte> rtp(12);
  rtp[0] = std::byte{first};
  rtp[1] = std::byte{96};
  Write16(rtp, 2, 10);
  Write32(rtp, 4, 480);
  Write32(rtp, 8, 0x01020304);
  return rtp;
}

std::vector<std::byte> EthernetFrame(std::span<const std::byte> rtp) {
  std::vector<std::byte> frame(14 + 20 + 8 + rtp.size());
  Write16(frame, 12, 0x0800);
  frame[14] = std::byte{0x45};
  Write16(frame, 16, static_cast<std::uint16_t>(20 + 8 + rtp.size()));
  frame[23] = std::byte{17};
  const std::size_t udp = 14 + 20;
  Write16(frame, udp, 45'000);
  Write16(frame, udp + 2, 46'000);
  Write16(frame, udp + 4, static_cast<std::uint16_t>(8 + rtp.size()));
  std::copy(rtp.begin(), rtp.end(), frame.begin() + static_cast<std::ptrdiff_t>(udp + 8));
  return frame;
}

int Fail(const std::string& message) {
  std::cerr << message << '\n';
  return 1;
}

bool RejectsMalformedEthernet() {
  auto rtp = BaseRtp();
  rtp.push_back(std::byte{0xAA});
  const auto valid = EthernetFrame(rtp);
  std::vector<std::pair<std::string, std::vector<std::byte>>> cases;
  cases.emplace_back("truncated Ethernet",
                     std::vector<std::byte>(valid.begin(), valid.begin() + 13));
  cases.emplace_back("truncated IPv4",
                     std::vector<std::byte>(valid.begin(), valid.begin() + 14 + 19));
  cases.emplace_back("truncated UDP",
                     std::vector<std::byte>(valid.begin(), valid.begin() + 14 + 20 + 7));
  cases.emplace_back("truncated RTP",
                     std::vector<std::byte>(valid.begin(), valid.begin() + 14 + 20 + 8 + 11));

  auto invalid_ip_length = valid;
  invalid_ip_length[14] = std::byte{0x44};
  cases.emplace_back("invalid IPv4 header length", std::move(invalid_ip_length));
  auto fragmented = valid;
  Write16(fragmented, 14 + 6, 1);
  cases.emplace_back("fragmented IPv4", std::move(fragmented));
  auto oversized_udp = valid;
  Write16(oversized_udp, 14 + 20 + 4, 4096);
  cases.emplace_back("oversized UDP length", std::move(oversized_udp));
  auto invalid_rtp_version = valid;
  invalid_rtp_version[14 + 20 + 8] = std::byte{0x40};
  cases.emplace_back("invalid RTP version", std::move(invalid_rtp_version));

  for (const auto& [name, frame] : cases) {
    if (audioscope::RtpParser::ParseEthernet(frame)) {
      std::cerr << "accepted " << name << '\n';
      return false;
    }
  }
  return true;
}

bool RejectsMalformedRtp() {
  std::vector<std::pair<std::string, std::vector<std::byte>>> cases;
  cases.emplace_back("truncated RTP base", std::vector<std::byte>(11, std::byte{0}));

  auto zero_padding = BaseRtp(0xA0);
  zero_padding.push_back(std::byte{0});
  cases.emplace_back("zero RTP padding", std::move(zero_padding));
  auto excessive_padding = BaseRtp(0xA0);
  excessive_padding.push_back(std::byte{5});
  cases.emplace_back("excessive RTP padding", std::move(excessive_padding));
  cases.emplace_back("truncated CSRC list", BaseRtp(0x81));
  cases.emplace_back("truncated extension preamble", BaseRtp(0x90));
  auto truncated_extension = BaseRtp(0x90);
  truncated_extension.resize(12 + 4 + 2);
  Write16(truncated_extension, 12, 0x1234);
  Write16(truncated_extension, 14, 1);
  cases.emplace_back("truncated extension payload", std::move(truncated_extension));

  for (const auto& [name, datagram] : cases) {
    if (audioscope::RtpParser::ParseRtp(datagram)) {
      std::cerr << "accepted " << name << '\n';
      return false;
    }
  }
  return true;
}

bool AcceptsRtpVariants() {
  auto csrc = BaseRtp(0x81);
  csrc.resize(12 + 4 + 2);
  Write32(csrc, 12, 0xAABBCCDD);
  csrc[16] = std::byte{1};
  csrc[17] = std::byte{2};
  const auto parsed_csrc = audioscope::RtpParser::ParseRtp(csrc);

  auto padded = BaseRtp(0xA0);
  padded.insert(padded.end(), {std::byte{1}, std::byte{2}, std::byte{0}, std::byte{2}});
  const auto parsed_padding = audioscope::RtpParser::ParseRtp(padded);

  auto unknown_extension = BaseRtp(0x90);
  unknown_extension.resize(12 + 4 + 4 + 2);
  Write16(unknown_extension, 12, 0x1234);
  Write16(unknown_extension, 14, 1);
  unknown_extension[20] = std::byte{1};
  unknown_extension[21] = std::byte{2};
  const auto parsed_unknown = audioscope::RtpParser::ParseRtp(unknown_extension);

  auto prime = BaseRtp(0x90);
  prime.resize(32 + 1);
  Write16(prime, 12, 0xBEDE);
  Write16(prime, 14, 4);
  Write64(prime, 16, 0x0102030405060708ULL);
  Write32(prime, 24, 480);
  prime[28] = std::byte{1};
  prime[29] = std::byte{2};
  const auto parsed_prime = audioscope::RtpParser::ParseRtp(prime);

  return parsed_csrc && parsed_csrc->payload_size == 2 && parsed_padding &&
         parsed_padding->payload_size == 2 && parsed_unknown && parsed_unknown->payload_size == 2 &&
         !parsed_unknown->sender_mono_ns && parsed_prime && parsed_prime->payload_size == 1 &&
         parsed_prime->sender_mono_ns == 0x0102030405060708ULL &&
         parsed_prime->frame_samples == 480 && parsed_prime->codec == 1 &&
         parsed_prime->channels == 2;
}

}  // namespace

int main() {
  if (!RejectsMalformedEthernet()) {
    return Fail("malformed Ethernet/IP/UDP/RTP rejection table failed");
  }
  if (!RejectsMalformedRtp()) {
    return Fail("malformed RTP rejection table failed");
  }
  if (!AcceptsRtpVariants()) {
    return Fail("positive RTP variant table failed");
  }
  return 0;
}
