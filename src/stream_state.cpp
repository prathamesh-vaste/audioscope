#include "stream_state.h"

#include <algorithm>
#include <cmath>
#include <stdexcept>

namespace audioscope {
namespace {

template <typename Integer>
std::int64_t UnwrapCounter(Integer value, std::int64_t reference) noexcept {
  constexpr std::int64_t kModulus = std::int64_t{1} << (sizeof(Integer) * 8);
  constexpr std::int64_t kHalf = kModulus / 2;
  std::int64_t candidate = (reference & ~(kModulus - 1)) | static_cast<std::int64_t>(value);
  if (candidate < reference - kHalf) {
    candidate += kModulus;
  } else if (candidate > reference + kHalf) {
    candidate -= kModulus;
  }
  return candidate;
}

std::size_t BurstBucket(std::uint64_t length) noexcept {
  if (length == 1) {
    return 0;
  }
  if (length == 2) {
    return 1;
  }
  if (length <= 4) {
    return 2;
  }
  if (length <= 8) {
    return 3;
  }
  return 4;
}

}  // namespace

StreamState::StreamState(std::uint32_t clock_rate_hz) : clock_rate_hz_(clock_rate_hz) {
  if (clock_rate_hz == 0) {
    throw std::invalid_argument("RTP clock rate must be nonzero");
  }
}

std::int64_t StreamState::UnwrapSequence(std::uint16_t sequence) const noexcept {
  return initialized_ ? UnwrapCounter(sequence, highest_sequence_) : sequence;
}

std::int64_t StreamState::UnwrapTimestamp(std::uint32_t timestamp) const noexcept {
  return jitter_initialized_ ? UnwrapCounter(timestamp, highest_timestamp_) : timestamp;
}

StreamState::SequenceSlot& StreamState::Slot(std::int64_t sequence) noexcept {
  return sequence_window_[static_cast<std::uint64_t>(sequence) & (kSequenceWindowSize - 1)];
}

const StreamState::SequenceSlot& StreamState::Slot(std::int64_t sequence) const noexcept {
  return sequence_window_[static_cast<std::uint64_t>(sequence) & (kSequenceWindowSize - 1)];
}

void StreamState::CloseLossRun(BurstMetrics& bursts, std::uint64_t& total_length,
                               std::uint64_t& open_run) noexcept {
  if (open_run == 0) {
    return;
  }
  ++bursts.count;
  total_length += open_run;
  bursts.max_length = std::max(bursts.max_length, open_run);
  ++bursts.histogram[BurstBucket(open_run)];
  open_run = 0;
}

void StreamState::CloseFinalizedLossRun() noexcept {
  CloseLossRun(finalized_bursts_, finalized_burst_total_length_, open_finalized_loss_run_);
}

void StreamState::AddFinalizedLoss(std::uint64_t count) noexcept {
  finalized_lost_ += count;
  open_finalized_loss_run_ += count;
}

void StreamState::FinalizeSequence(std::int64_t sequence) noexcept {
  auto& slot = Slot(sequence);
  if (slot.sequence == sequence && slot.received) {
    CloseFinalizedLossRun();
  } else {
    AddFinalizedLoss(1);
  }
  if (slot.sequence == sequence) {
    slot = SequenceSlot{};
  }
}

void StreamState::AdvanceWindow(std::int64_t new_highest) noexcept {
  const std::int64_t target_finalized =
      new_highest - static_cast<std::int64_t>(kSequenceWindowSize);
  if (target_finalized <= finalized_through_) {
    highest_sequence_ = new_highest;
    return;
  }

  const std::int64_t last_active_to_finalize = std::min(highest_sequence_, target_finalized);
  for (std::int64_t sequence = finalized_through_ + 1; sequence <= last_active_to_finalize;
       ++sequence) {
    FinalizeSequence(sequence);
  }
  if (target_finalized > last_active_to_finalize) {
    AddFinalizedLoss(static_cast<std::uint64_t>(target_finalized - last_active_to_finalize));
  }
  finalized_through_ = target_finalized;
  highest_sequence_ = new_highest;
}

void StreamState::UpdateJitter(const RtpPacket& packet, std::int64_t arrival_ns) noexcept {
  const std::int64_t timestamp = UnwrapTimestamp(packet.timestamp);
  if (!jitter_initialized_) {
    jitter_initialized_ = true;
    jitter_arrival_reference_ns_ = arrival_ns;
    timestamp_reference_ = timestamp;
    highest_timestamp_ = timestamp;
    previous_transit_ = 0.0;
    return;
  }
  highest_timestamp_ = std::max(highest_timestamp_, timestamp);
  const double arrival_units = static_cast<double>(arrival_ns - jitter_arrival_reference_ns_) *
                               static_cast<double>(clock_rate_hz_) / 1'000'000'000.0;
  const double transit = arrival_units - static_cast<double>(timestamp - timestamp_reference_);
  const double difference = std::abs(transit - previous_transit_);
  jitter_timestamp_units_ += (difference - jitter_timestamp_units_) / 16.0;
  previous_transit_ = transit;
}

void StreamState::UpdateOwd(const RtpPacket& packet, std::int64_t arrival_ns) {
  if (!packet.sender_mono_ns) {
    return;
  }
  if (owd_window_.size() == kOwdWindowLimit) {
    if (!owd_minimums_.empty() && owd_minimums_.front() == owd_window_.front()) {
      owd_minimums_.pop_front();
    }
    owd_window_.pop_front();
  }
  const auto raw = arrival_ns - static_cast<std::int64_t>(*packet.sender_mono_ns);
  owd_window_.emplace_back(arrival_ns, raw);
  while (!owd_minimums_.empty() && owd_minimums_.back().second >= raw) {
    owd_minimums_.pop_back();
  }
  owd_minimums_.emplace_back(arrival_ns, raw);
  const auto cutoff = arrival_ns - 60'000'000'000LL;
  while (!owd_window_.empty() && owd_window_.front().first < cutoff) {
    if (!owd_minimums_.empty() && owd_minimums_.front() == owd_window_.front()) {
      owd_minimums_.pop_front();
    }
    owd_window_.pop_front();
  }
  owd_deviation_ms_ = static_cast<double>(raw - owd_minimums_.front().second) / 1'000'000.0;
  has_owd_ = true;
}

void StreamState::AddPacket(const RtpPacket& packet, std::int64_t arrival_ns) {
  if (initialized_ && packet.ssrc != ssrc_) {
    throw std::invalid_argument("StreamState cannot mix SSRC values");
  }
  const std::int64_t sequence = UnwrapSequence(packet.sequence);
  if (!initialized_) {
    initialized_ = true;
    ssrc_ = packet.ssrc;
    base_sequence_ = sequence;
    highest_sequence_ = sequence;
    finalized_through_ = sequence - 1;
    first_arrival_ns_ = arrival_ns;
    Slot(sequence) = SequenceSlot{.sequence = sequence, .received = true};
    received_unique_ = 1;
  } else if (sequence > highest_sequence_) {
    AdvanceWindow(sequence);
    Slot(sequence) = SequenceSlot{.sequence = sequence, .received = true};
    ++received_unique_;
  } else if (sequence <= finalized_through_) {
    ++reordered_;
  } else {
    auto& slot = Slot(sequence);
    if (slot.sequence == sequence && slot.received) {
      ++duplicates_;
    } else {
      slot = SequenceSlot{.sequence = sequence, .received = true};
      ++received_unique_;
      ++reordered_;
    }
  }

  last_arrival_ns_ = arrival_ns;
  ++packet_count_;
  payload_bytes_ += packet.payload_size;
  UpdateJitter(packet, arrival_ns);
  UpdateOwd(packet, arrival_ns);
}

StreamMetrics StreamState::Metrics() const {
  StreamMetrics metrics{
      .ssrc = ssrc_,
      .received_unique = received_unique_,
      .reordered = reordered_,
      .duplicates = duplicates_,
      .payload_bytes = payload_bytes_,
      .jitter_us = jitter_timestamp_units_ * 1'000'000.0 / clock_rate_hz_,
      .owd_deviation_ms = owd_deviation_ms_,
      .has_owd = has_owd_,
      .bursts = finalized_bursts_,
  };
  if (!initialized_) {
    return metrics;
  }
  metrics.expected = static_cast<std::uint64_t>(highest_sequence_ - base_sequence_ + 1);
  metrics.lost = finalized_lost_;

  std::uint64_t burst_total_length = finalized_burst_total_length_;
  std::uint64_t open_loss_run = open_finalized_loss_run_;
  for (std::int64_t sequence = finalized_through_ + 1; sequence <= highest_sequence_; ++sequence) {
    const auto& slot = Slot(sequence);
    if (slot.sequence == sequence && slot.received) {
      CloseLossRun(metrics.bursts, burst_total_length, open_loss_run);
    } else {
      ++metrics.lost;
      ++open_loss_run;
    }
  }
  CloseLossRun(metrics.bursts, burst_total_length, open_loss_run);
  if (metrics.bursts.count > 0) {
    metrics.bursts.mean_length = static_cast<double>(burst_total_length) / metrics.bursts.count;
  }

  const double duration_seconds =
      static_cast<double>(last_arrival_ns_ - first_arrival_ns_) / 1'000'000'000.0;
  if (duration_seconds > 0.0) {
    metrics.packet_rate = static_cast<double>(packet_count_) / duration_seconds;
    metrics.bitrate_bps = static_cast<double>(payload_bytes_) * 8.0 / duration_seconds;
  }
  return metrics;
}

}  // namespace audioscope
