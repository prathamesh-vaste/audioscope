// This module reads packet records from an offline libpcap capture. It applies
// the same media-port filter used by future live capture and reports nanosecond
// arrival times. Callbacks receive borrowed frame bytes that remain valid only
// for the duration of the callback.
#ifndef AUDIOSCOPE_SRC_CAPTURE_H_
#define AUDIOSCOPE_SRC_CAPTURE_H_

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <span>
#include <string>
#include <thread>

#include "bounded_queue.h"

namespace audioscope {

class OfflineCapture {
 public:
  using PacketCallback =
      std::function<void(std::int64_t arrival_ns, std::span<const std::byte> frame)>;

  explicit OfflineCapture(const std::filesystem::path& path, std::uint16_t media_port = 46000);
  void ForEachPacket(const PacketCallback& callback) const;

 private:
  std::filesystem::path path_;
  std::uint16_t media_port_;
};

struct PacketEvent {
  static constexpr std::size_t kMaximumBytes = 2048;
  std::int64_t arrival_ns = 0;
  std::size_t size = 0;
  std::array<std::byte, kMaximumBytes> bytes{};
};

struct CaptureCounters {
  std::uint64_t ps_recv = 0;
  std::uint64_t ps_drop = 0;
  std::uint64_t ps_ifdrop = 0;
  std::uint64_t queue_drops = 0;
};

bool NormalizeLinkLayerPacket(int link_type, std::span<const std::byte> captured,
                              PacketEvent& event) noexcept;

class LiveCapture {
 public:
  LiveCapture(std::string interface, std::uint16_t media_port = 46000);
  ~LiveCapture();
  void Start();
  void Stop() noexcept;
  bool TryPop(PacketEvent& event) { return queue_.TryPop(event); }
  [[nodiscard]] bool running() const noexcept { return running_.load(); }
  [[nodiscard]] CaptureCounters counters() const noexcept;

 private:
  void Run() noexcept;
  std::string interface_;
  std::uint16_t media_port_;
  int link_type_ = 0;
  void* handle_ = nullptr;
  BoundedQueue<PacketEvent, 1024> queue_;
  std::atomic<bool> running_{false};
  std::atomic<std::uint64_t> ps_recv_{0};
  std::atomic<std::uint64_t> ps_drop_{0};
  std::atomic<std::uint64_t> ps_ifdrop_{0};
  std::thread thread_;
};

}  // namespace audioscope

#endif  // AUDIOSCOPE_SRC_CAPTURE_H_
