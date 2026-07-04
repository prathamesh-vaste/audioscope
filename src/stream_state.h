// This module incrementally computes RFC 3550 and audio-stream health metrics for one SSRC. It
// uses fixed-size sequence history, so memory and snapshot work remain bounded for captures of any
// duration. State has a single writer, so packet updates require no synchronization.
#ifndef AUDIOSCOPE_SRC_STREAM_STATE_H_
#define AUDIOSCOPE_SRC_STREAM_STATE_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <utility>

#include "rtp_parser.h"

namespace audioscope {

struct BurstMetrics {
  std::uint64_t count = 0;
  double mean_length = 0.0;
  std::uint64_t max_length = 0;
  std::array<std::uint64_t, 5> histogram{};
};

struct StreamMetrics {
  std::uint32_t ssrc = 0;
  std::uint64_t expected = 0;
  std::uint64_t received_unique = 0;
  std::uint64_t lost = 0;
  std::uint64_t reordered = 0;
  std::uint64_t duplicates = 0;
  std::uint64_t payload_bytes = 0;
  double jitter_us = 0.0;
  double packet_rate = 0.0;
  double bitrate_bps = 0.0;
  double owd_deviation_ms = 0.0;
  bool has_owd = false;
  BurstMetrics bursts{};
};

class StreamState {
 public:
  static constexpr std::size_t kSequenceWindowSize = 1024;

  explicit StreamState(std::uint32_t clock_rate_hz = 48'000);

  void AddPacket(const RtpPacket& packet, std::int64_t arrival_ns);
  [[nodiscard]] StreamMetrics Metrics() const;

 private:
  struct SequenceSlot {
    std::int64_t sequence = std::numeric_limits<std::int64_t>::min();
    bool received = false;
  };

  [[nodiscard]] std::int64_t UnwrapSequence(std::uint16_t sequence) const noexcept;
  [[nodiscard]] std::int64_t UnwrapTimestamp(std::uint32_t timestamp) const noexcept;
  [[nodiscard]] SequenceSlot& Slot(std::int64_t sequence) noexcept;
  [[nodiscard]] const SequenceSlot& Slot(std::int64_t sequence) const noexcept;
  void AdvanceWindow(std::int64_t new_highest) noexcept;
  void FinalizeSequence(std::int64_t sequence) noexcept;
  void AddFinalizedLoss(std::uint64_t count) noexcept;
  void CloseFinalizedLossRun() noexcept;
  static void CloseLossRun(BurstMetrics& bursts, std::uint64_t& total_length,
                           std::uint64_t& open_run) noexcept;
  void UpdateJitter(const RtpPacket& packet, std::int64_t arrival_ns) noexcept;
  void UpdateOwd(const RtpPacket& packet, std::int64_t arrival_ns);

  std::uint32_t clock_rate_hz_;
  std::uint32_t ssrc_ = 0;
  bool initialized_ = false;
  std::int64_t base_sequence_ = 0;
  std::int64_t highest_sequence_ = 0;
  std::int64_t finalized_through_ = -1;
  std::array<SequenceSlot, kSequenceWindowSize> sequence_window_{};
  std::uint64_t received_unique_ = 0;
  std::uint64_t finalized_lost_ = 0;
  std::uint64_t reordered_ = 0;
  std::uint64_t duplicates_ = 0;
  BurstMetrics finalized_bursts_{};
  std::uint64_t finalized_burst_total_length_ = 0;
  std::uint64_t open_finalized_loss_run_ = 0;

  std::uint64_t payload_bytes_ = 0;
  std::uint64_t packet_count_ = 0;
  std::int64_t first_arrival_ns_ = 0;
  std::int64_t last_arrival_ns_ = 0;

  bool jitter_initialized_ = false;
  std::int64_t jitter_arrival_reference_ns_ = 0;
  std::int64_t highest_timestamp_ = 0;
  std::int64_t timestamp_reference_ = 0;
  double previous_transit_ = 0.0;
  double jitter_timestamp_units_ = 0.0;

  static constexpr std::size_t kOwdWindowLimit = 8192;
  std::deque<std::pair<std::int64_t, std::int64_t>> owd_window_;
  std::deque<std::pair<std::int64_t, std::int64_t>> owd_minimums_;
  double owd_deviation_ms_ = 0.0;
  bool has_owd_ = false;
};

}  // namespace audioscope

#endif  // AUDIOSCOPE_SRC_STREAM_STATE_H_
