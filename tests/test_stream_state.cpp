#include <array>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <set>
#include <string>

#include "stream_state.h"

namespace {

audioscope::RtpPacket Packet(std::uint64_t sequence, std::uint32_t timestamp = 0) {
  return audioscope::RtpPacket{
      .payload_type = 96,
      .sequence = static_cast<std::uint16_t>(sequence),
      .timestamp = timestamp,
      .ssrc = 7,
      .payload_size = 160,
  };
}

int Fail(const std::string& message) {
  std::cerr << message << '\n';
  return 1;
}

bool SameSnapshot(const audioscope::StreamMetrics& left, const audioscope::StreamMetrics& right) {
  return left.expected == right.expected && left.received_unique == right.received_unique &&
         left.lost == right.lost && left.reordered == right.reordered &&
         left.duplicates == right.duplicates && left.bursts.count == right.bursts.count &&
         left.bursts.mean_length == right.bursts.mean_length &&
         left.bursts.max_length == right.bursts.max_length &&
         left.bursts.histogram == right.bursts.histogram;
}

bool TestLongCaptureAndWrap() {
  audioscope::StreamState state;
  constexpr std::uint64_t kStart = 65'000;
  constexpr std::uint64_t kCount = 8'000;
  const std::set<std::uint64_t> missing = {kStart + 1300, kStart + 1301, kStart + 4097};
  for (std::uint64_t index = 0; index < kCount; ++index) {
    const auto sequence = kStart + index;
    if (!missing.contains(sequence)) {
      state.AddPacket(Packet(sequence, static_cast<std::uint32_t>(index * 480)),
                      static_cast<std::int64_t>(index * 10'000'000));
    }
    if (index % 257 == 0 && !SameSnapshot(state.Metrics(), state.Metrics())) {
      return false;
    }
  }
  const auto metrics = state.Metrics();
  return metrics.expected == kCount && metrics.received_unique == kCount - missing.size() &&
         metrics.lost == missing.size() && metrics.reordered == 0 && metrics.duplicates == 0 &&
         metrics.bursts.count == 2 && metrics.bursts.max_length == 2;
}

bool TestRepairDuplicateAndFinalizedLatePacket() {
  audioscope::StreamState repair;
  repair.AddPacket(Packet(0), 0);
  repair.AddPacket(Packet(2), 20'000'000);
  const auto provisional = repair.Metrics();
  repair.AddPacket(Packet(1), 10'000'000);
  const auto repaired = repair.Metrics();
  repair.AddPacket(Packet(1), 10'000'000);
  const auto duplicated = repair.Metrics();
  if (provisional.lost != 1 || repaired.lost != 0 || repaired.bursts.count != 0 ||
      repaired.reordered != 1 || duplicated.duplicates != 1) {
    return false;
  }

  audioscope::StreamState finalized;
  finalized.AddPacket(Packet(0), 0);
  for (std::uint64_t sequence = 2; sequence <= 1'025; ++sequence) {
    finalized.AddPacket(Packet(sequence), static_cast<std::int64_t>(sequence * 10'000'000));
  }
  const auto before = finalized.Metrics();
  finalized.AddPacket(Packet(1), 10'000'000);
  const auto after = finalized.Metrics();
  return before.lost == 1 && after.lost == 1 && after.received_unique == before.received_unique &&
         after.reordered == before.reordered + 1;
}

bool TestBoundaryRunAndHistogram() {
  audioscope::StreamState boundary;
  for (std::uint64_t sequence = 0; sequence <= 2'100; ++sequence) {
    if (sequence < 1'022 || sequence > 1'026) {
      boundary.AddPacket(Packet(sequence), static_cast<std::int64_t>(sequence * 10'000'000));
    }
  }
  const auto boundary_metrics = boundary.Metrics();
  if (boundary_metrics.lost != 5 || boundary_metrics.bursts.count != 1 ||
      boundary_metrics.bursts.max_length != 5 || boundary_metrics.bursts.histogram[3] != 1) {
    return false;
  }

  audioscope::StreamState histogram;
  const std::array<std::uint64_t, 7> lengths = {1, 2, 3, 4, 5, 8, 9};
  std::uint64_t sequence = 0;
  histogram.AddPacket(Packet(sequence), 0);
  for (const auto length : lengths) {
    sequence += length + 1;
    histogram.AddPacket(Packet(sequence), static_cast<std::int64_t>(sequence * 10'000'000));
    ++sequence;
    histogram.AddPacket(Packet(sequence), static_cast<std::int64_t>(sequence * 10'000'000));
  }
  const auto metrics = histogram.Metrics();
  const std::array<std::uint64_t, 5> expected_histogram = {1, 1, 2, 2, 1};
  return metrics.lost == 32 && metrics.bursts.count == 7 && metrics.bursts.max_length == 9 &&
         metrics.bursts.histogram == expected_histogram &&
         std::abs(metrics.bursts.mean_length - 32.0 / 7.0) < 1e-12;
}

bool TestNon48KhzJitter() {
  audioscope::StreamState state(90'000);
  state.AddPacket(Packet(1, 0), 0);
  state.AddPacket(Packet(2, 900), 11'000'000);
  return std::abs(state.Metrics().jitter_us - 62.5) < 1e-9;
}

}  // namespace

int main() {
  static_assert(audioscope::StreamState::kSequenceWindowSize == 1024);
  if (!TestLongCaptureAndWrap()) {
    return Fail("long capture, wraparound, or repeated snapshot regression failed");
  }
  if (!TestRepairDuplicateAndFinalizedLatePacket()) {
    return Fail("repair, duplicate, or finalized-late regression failed");
  }
  if (!TestBoundaryRunAndHistogram()) {
    return Fail("circular-boundary or histogram-boundary regression failed");
  }
  if (!TestNon48KhzJitter()) {
    return Fail("90 kHz RTP jitter conversion regression failed");
  }
  return 0;
}
