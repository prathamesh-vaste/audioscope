#include "capture.h"

#include <pcap/pcap.h>
#include <sys/socket.h>

#include <array>
#include <chrono>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>

namespace audioscope {
namespace {

struct PcapCloser {
  void operator()(pcap_t* handle) const noexcept { pcap_close(handle); }
};

using PcapHandle = std::unique_ptr<pcap_t, PcapCloser>;

}  // namespace

OfflineCapture::OfflineCapture(const std::filesystem::path& path, std::uint16_t media_port)
    : path_(path), media_port_(media_port) {}

void OfflineCapture::ForEachPacket(const PacketCallback& callback) const {
  std::array<char, PCAP_ERRBUF_SIZE> error{};
  PcapHandle capture(pcap_open_offline(path_.string().c_str(), error.data()));
  if (!capture) {
    throw std::runtime_error("could not open pcap: " + std::string(error.data()));
  }
  if (pcap_datalink(capture.get()) != DLT_EN10MB) {
    throw std::runtime_error("only Ethernet pcap files are supported");
  }

  const std::string expression = "udp dst port " + std::to_string(media_port_);
  bpf_program filter{};
  if (pcap_compile(capture.get(), &filter, expression.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
    throw std::runtime_error("could not compile pcap filter: " +
                             std::string(pcap_geterr(capture.get())));
  }
  if (pcap_setfilter(capture.get(), &filter) != 0) {
    pcap_freecode(&filter);
    throw std::runtime_error("could not apply pcap filter: " +
                             std::string(pcap_geterr(capture.get())));
  }
  pcap_freecode(&filter);

  pcap_pkthdr* header = nullptr;
  const u_char* data = nullptr;
  int result = 0;
  while ((result = pcap_next_ex(capture.get(), &header, &data)) == 1) {
    const auto arrival_ns = static_cast<std::int64_t>(header->ts.tv_sec) * 1'000'000'000LL +
                            static_cast<std::int64_t>(header->ts.tv_usec) * 1'000LL;
    callback(arrival_ns,
             std::span<const std::byte>(reinterpret_cast<const std::byte*>(data), header->caplen));
  }
  if (result == -1) {
    throw std::runtime_error("error reading pcap: " + std::string(pcap_geterr(capture.get())));
  }
}

LiveCapture::LiveCapture(std::string interface, std::uint16_t media_port)
    : interface_(std::move(interface)), media_port_(media_port) {}

LiveCapture::~LiveCapture() { Stop(); }

bool NormalizeLinkLayerPacket(int link_type, std::span<const std::byte> captured,
                              PacketEvent& event) noexcept {
  if (link_type == DLT_EN10MB) {
    event.size = std::min(captured.size(), event.bytes.size());
    std::memcpy(event.bytes.data(), captured.data(), event.size);
    return true;
  }
  if (link_type != DLT_NULL || captured.size() < sizeof(std::uint32_t)) return false;

  std::uint32_t family = 0;
  std::memcpy(&family, captured.data(), sizeof(family));
  if (family != AF_INET) return false;

  constexpr std::size_t kNullHeaderBytes = sizeof(std::uint32_t);
  constexpr std::size_t kEthernetHeaderBytes = 14;
  constexpr std::size_t kEtherTypeOffset = 12;
  const auto payload = captured.subspan(kNullHeaderBytes);
  const auto payload_size = std::min(payload.size(), event.bytes.size() - kEthernetHeaderBytes);
  std::fill_n(event.bytes.begin(), kEthernetHeaderBytes, std::byte{0});
  event.bytes[kEtherTypeOffset] = std::byte{0x08};
  event.bytes[kEtherTypeOffset + 1] = std::byte{0x00};
  std::memcpy(event.bytes.data() + kEthernetHeaderBytes, payload.data(), payload_size);
  event.size = kEthernetHeaderBytes + payload_size;
  return true;
}

void LiveCapture::Start() {
  if (running_.exchange(true)) return;
  std::array<char, PCAP_ERRBUF_SIZE> error{};
  auto* capture =
      pcap_open_live(interface_.c_str(), PacketEvent::kMaximumBytes, 1, 100, error.data());
  if (!capture) {
    running_ = false;
    throw std::runtime_error("could not open interface " + interface_ + ": " + error.data());
  }
  link_type_ = pcap_datalink(capture);
  if (link_type_ != DLT_EN10MB && link_type_ != DLT_NULL) {
    pcap_close(capture);
    running_ = false;
    throw std::runtime_error("live interface has an unsupported link type");
  }
  const std::string expression = "udp dst port " + std::to_string(media_port_);
  bpf_program filter{};
  if (pcap_compile(capture, &filter, expression.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0 ||
      pcap_setfilter(capture, &filter) != 0) {
    const std::string message = pcap_geterr(capture);
    pcap_freecode(&filter);
    pcap_close(capture);
    running_ = false;
    throw std::runtime_error("could not apply live capture filter: " + message);
  }
  pcap_freecode(&filter);
  handle_ = capture;
  thread_ = std::thread(&LiveCapture::Run, this);
}

void LiveCapture::Stop() noexcept {
  if (!running_.exchange(false)) return;
  if (thread_.joinable()) thread_.join();
  auto* capture = static_cast<pcap_t*>(handle_);
  if (capture) {
    pcap_stat stats{};
    if (pcap_stats(capture, &stats) == 0) {
      ps_recv_ = stats.ps_recv;
      ps_drop_ = stats.ps_drop;
      ps_ifdrop_ = stats.ps_ifdrop;
    }
    pcap_close(capture);
  }
  handle_ = nullptr;
}

void LiveCapture::Run() noexcept {
  auto* capture = static_cast<pcap_t*>(handle_);
  std::int64_t capture_reference_ns = 0;
  std::int64_t monotonic_reference_ns = 0;
  while (running_) {
    pcap_pkthdr* header = nullptr;
    const u_char* data = nullptr;
    const int result = pcap_next_ex(capture, &header, &data);
    if (result == 0) continue;
    if (result < 0) break;
    PacketEvent event;
    const auto capture_ns = static_cast<std::int64_t>(header->ts.tv_sec) * 1'000'000'000LL +
                            static_cast<std::int64_t>(header->ts.tv_usec) * 1'000LL;
    if (capture_reference_ns == 0) {
      capture_reference_ns = capture_ns;
      monotonic_reference_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                                   std::chrono::steady_clock::now().time_since_epoch())
                                   .count();
    }
    event.arrival_ns = monotonic_reference_ns + capture_ns - capture_reference_ns;
    const auto captured =
        std::span<const std::byte>(reinterpret_cast<const std::byte*>(data), header->caplen);
    if (NormalizeLinkLayerPacket(link_type_, captured, event)) queue_.TryPush(std::move(event));
  }
}

CaptureCounters LiveCapture::counters() const noexcept {
  return {.ps_recv = ps_recv_.load(),
          .ps_drop = ps_drop_.load(),
          .ps_ifdrop = ps_ifdrop_.load(),
          .queue_drops = queue_.drops()};
}

}  // namespace audioscope
