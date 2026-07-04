// This module validates SyncStream receiver telemetry and owns the UDP ingestion worker. The worker
// publishes immutable parsed events through a fixed-capacity queue and never mutates dashboard
// state. Malformed datagrams and queue overflows are counted without terminating ingestion.
#ifndef AUDIOSCOPE_SRC_STATS_INGEST_H_
#define AUDIOSCOPE_SRC_STATS_INGEST_H_

#include <atomic>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

#include "bounded_queue.h"

namespace audioscope {

struct ReceiverStats {
  std::int64_t t_mono_ns = 0;
  std::string name;
  std::uint32_t ssrc = 0;
  std::uint64_t rx_pkts = 0;
  std::uint64_t lost = 0;
  std::uint64_t reordered = 0;
  std::uint64_t duplicates = 0;
  double jitter_us = 0;
  double buffer_ms = 0;
  double target_ms = 0;
  std::uint64_t concealed_frames = 0;
  std::uint64_t underruns = 0;
  std::int64_t clock_offset_ns = 0;
  double clock_drift_ppb = 0;
  double sync_rtt_us = 0;
  bool sync_ok = false;
  double asrc_ratio = 1;
  double play_err_us = 0;
};

std::optional<ReceiverStats> ParseReceiverStats(std::string_view datagram) noexcept;

class StatsWorker {
 public:
  explicit StatsWorker(std::uint16_t port = 46010);
  ~StatsWorker();
  void Start();
  void Stop() noexcept;
  bool TryPop(ReceiverStats& stats) { return queue_.TryPop(stats); }
  [[nodiscard]] bool running() const noexcept { return running_.load(); }
  [[nodiscard]] std::uint64_t malformed() const noexcept { return malformed_.load(); }
  [[nodiscard]] std::uint64_t queue_drops() const noexcept { return queue_.drops(); }
  [[nodiscard]] std::uint16_t bound_port() const noexcept { return bound_port_.load(); }

 private:
  void Run() noexcept;
  std::uint16_t port_;
  int socket_ = -1;
  BoundedQueue<ReceiverStats, 256> queue_;
  std::atomic<bool> running_{false};
  std::atomic<std::uint64_t> malformed_{0};
  std::atomic<std::uint16_t> bound_port_{0};
  std::thread thread_;
};

}  // namespace audioscope

#endif  // AUDIOSCOPE_SRC_STATS_INGEST_H_
