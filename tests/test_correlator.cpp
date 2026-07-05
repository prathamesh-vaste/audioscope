#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#include "correlator.h"

namespace {

int Fail(const std::string& message) {
  std::cerr << message << '\n';
  return 1;
}

const audioscope::Anomaly* Find(const std::vector<audioscope::Anomaly>& anomalies,
                                audioscope::AnomalyType type) {
  for (const auto& anomaly : anomalies) {
    if (anomaly.type == type) return &anomaly;
  }
  return nullptr;
}

}  // namespace

int main() {
  audioscope::Correlator correlator;
  audioscope::Bucket loss{.t_mono_ns = 1'000'000'000,
                          .ssrc = 0x1234,
                          .name = "receiver-left",
                          .packets = 88,
                          .lost = 12,
                          .loss_percent = 12,
                          .max_burst = 12,
                          .target_ms = 150};
  auto emitted = correlator.ProcessClosed({&loss, 1}, 2'000'000'000);
  const auto* loss_event = Find(emitted, audioscope::AnomalyType::kLossBurst);
  if (loss_event == nullptr || loss_event->duration_ms != 120 || loss_event->severity != "crit") {
    return Fail("120 ms LOSS_BURST was not detected");
  }
  if (audioscope::SerializeAnomaly(*loss_event).find("\"kind\":\"loss_burst\"") ==
      std::string::npos) {
    return Fail("LOSS_BURST JSONL event kind is not canonical");
  }

  audioscope::Bucket underrun{.t_mono_ns = 2'000'000'000,
                              .ssrc = 0x1234,
                              .name = "receiver-left",
                              .packets = 100,
                              .target_ms = 150,
                              .underruns_delta = 1};
  emitted = correlator.ProcessClosed({&underrun, 1}, 3'000'000'000);
  const auto* underrun_event = Find(emitted, audioscope::AnomalyType::kUnderrun);
  if (underrun_event == nullptr || !underrun_event->cause ||
      underrun_event->cause->type != audioscope::AnomalyType::kLossBurst ||
      underrun_event->cause->delta_ms != 1'000) {
    return Fail("UNDERRUN was not linked to the preceding LOSS_BURST");
  }

  audioscope::Correlator detector;
  std::vector<audioscope::Anomaly> all;
  for (std::int64_t second = 1; second <= 5; ++second) {
    audioscope::Bucket baseline{.t_mono_ns = second * 1'000'000'000,
                                .ssrc = 9,
                                .packets = 100,
                                .jitter_us = 100,
                                .owd_deviation_ms = second >= 3 ? 25.0 : 0.0};
    auto events = detector.ProcessClosed({&baseline, 1}, (second + 1) * 1'000'000'000);
    all.insert(all.end(), events.begin(), events.end());
  }
  audioscope::Bucket spike{.t_mono_ns = 6'000'000'000,
                           .ssrc = 9,
                           .packets = 100,
                           .jitter_us = 500,
                           .concealed_delta = 6,
                           .clock_offset_ns = 6'000'000};
  auto events = detector.ProcessClosed({&spike, 1}, 7'000'000'000);
  all.insert(all.end(), events.begin(), events.end());
  if (Find(all, audioscope::AnomalyType::kJitterSpike) == nullptr ||
      Find(all, audioscope::AnomalyType::kOwdStep) == nullptr ||
      Find(all, audioscope::AnomalyType::kConcealmentRun) == nullptr ||
      Find(all, audioscope::AnomalyType::kClockAnomaly) == nullptr) {
    return Fail("one or more anomaly detectors did not trigger");
  }

  static_cast<void>(detector.ProcessClosed({}, 10'000'000'000));
  if (Find(detector.Anomalies(), audioscope::AnomalyType::kSilentStream) == nullptr) {
    return Fail("SILENT_STREAM was not detected");
  }
  if (detector.Anomalies().size() > audioscope::Correlator::kMaximumRetainedAnomalies) {
    return Fail("anomaly retention is unbounded");
  }
  audioscope::Correlator bounded;
  for (std::int64_t second = 1; second <= 5'000; ++second) {
    audioscope::Bucket lossy{.t_mono_ns = second * 1'000'000'000,
                             .ssrc = 77,
                             .packets = 98,
                             .lost = 2,
                             .loss_percent = 2};
    static_cast<void>(bounded.ProcessClosed({&lossy, 1}, (second + 1) * 1'000'000'000));
  }
  if (bounded.Anomalies().size() != audioscope::Correlator::kMaximumRetainedAnomalies) {
    return Fail("anomaly retention did not evict at its fixed limit");
  }
  return 0;
}
