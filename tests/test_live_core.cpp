#include <arpa/inet.h>
#include <pcap/pcap.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>

#include "bounded_queue.h"
#include "capture.h"
#include "dashboard_format.h"
#include "jsonl_sink.h"
#include "stats_ingest.h"
#include "timeline.h"

namespace {

int Fail(const std::string& message) {
  std::cerr << message << '\n';
  return 1;
}

audioscope::ReceiverStats Stats(std::uint64_t concealed, std::uint64_t underruns) {
  return audioscope::ReceiverStats{.t_mono_ns = 1'000'000'000,
                                   .name = "pi-left",
                                   .ssrc = 7,
                                   .rx_pkts = 100,
                                   .lost = 2,
                                   .reordered = 3,
                                   .duplicates = 4,
                                   .jitter_us = 250.0,
                                   .buffer_ms = 140.0,
                                   .target_ms = 150.0,
                                   .concealed_frames = concealed,
                                   .underruns = underruns,
                                   .clock_offset_ns = 12,
                                   .clock_drift_ppb = 34.0,
                                   .sync_rtt_us = 56.0,
                                   .sync_ok = true,
                                   .asrc_ratio = 1.0001,
                                   .play_err_us = -20.0};
}

}  // namespace

int main() {
  audioscope::Bucket long_name_bucket{.name = "receiver-name-that-is-far-too-long",
                                      .packet_rate = 99,
                                      .bitrate_bps = 128'000,
                                      .loss_percent = 5,
                                      .max_burst = 3,
                                      .jitter_us = 250,
                                      .buffer_ms = 140,
                                      .target_ms = 150,
                                      .concealed_delta = 2,
                                      .underruns_delta = 1};
  const auto table_header = audioscope::FormatDashboardTableHeader();
  const auto table_row = audioscope::FormatDashboardTableRow(long_name_bucket);
  if (table_row.size() != table_header.size() ||
      table_row.substr(0, 20) != "receiver-name-tha...") {
    return Fail("dashboard fixed-width long-name formatting failed");
  }

  std::array<std::byte, 24> null_frame{};
  const std::uint32_t ipv4_family = AF_INET;
  std::memcpy(null_frame.data(), &ipv4_family, sizeof(ipv4_family));
  null_frame[4] = std::byte{0x45};
  audioscope::PacketEvent normalized;
  if (!audioscope::NormalizeLinkLayerPacket(DLT_NULL, null_frame, normalized) ||
      normalized.size != 34 || normalized.bytes[12] != std::byte{0x08} ||
      normalized.bytes[13] != std::byte{0x00} || normalized.bytes[14] != std::byte{0x45}) {
    return Fail("macOS loopback normalization failed");
  }

  audioscope::BoundedQueue<int, 2> queue;
  if (!queue.TryPush(1) || !queue.TryPush(2) || queue.TryPush(3) || queue.drops() != 1) {
    return Fail("bounded queue overflow accounting failed");
  }
  audioscope::BoundedQueue<audioscope::PacketEvent, 1> packet_queue;
  audioscope::PacketEvent packet;
  if (!packet_queue.TryPush(packet) || packet_queue.TryPush(packet) || packet_queue.drops() != 1) {
    return Fail("packet queue overflow accounting failed");
  }
  audioscope::BoundedQueue<audioscope::ReceiverStats, 1> stats_queue;
  if (!stats_queue.TryPush(Stats(1, 1)) || stats_queue.TryPush(Stats(2, 2)) ||
      stats_queue.drops() != 1) {
    return Fail("stats queue overflow accounting failed");
  }
  int value = 0;
  if (!queue.TryPop(value) || value != 1 || !queue.TryPop(value) || value != 2 ||
      queue.TryPop(value)) {
    return Fail("bounded queue FIFO failed");
  }

  const std::string valid =
      R"({"v":1,"t_mono_ns":1,"name":"pi-left","ssrc":7,"rx_pkts":100,)"
      R"("lost":2,"reordered":3,"dup":4,"jitter_rfc3550_us":250,"buffer_ms":140,)"
      R"("target_ms":150,"concealed_frames":9,"underruns":2,"clock_offset_ns":12,)"
      R"("clock_drift_ppb":34,"sync_rtt_us":56,"sync_ok":true,"asrc_ratio":1.0001,)"
      R"("play_err_us":-20,"future_field":99})";
  const auto parsed = audioscope::ParseReceiverStats(valid);
  if (!parsed || parsed->name != "pi-left" || parsed->duplicates != 4 ||
      audioscope::ParseReceiverStats("not-json") || audioscope::ParseReceiverStats(R"({"v":2})")) {
    return Fail("stats schema parsing failed");
  }

  audioscope::Timeline timeline(3);
  audioscope::StreamMetrics first_metrics{.ssrc = 7,
                                          .expected = 100,
                                          .received_unique = 98,
                                          .lost = 2,
                                          .reordered = 3,
                                          .duplicates = 4,
                                          .payload_bytes = 16'000,
                                          .jitter_us = 250};
  timeline.ObserveStream(1'000'000'000, first_metrics);
  timeline.ObserveStats(1'000'000'000, Stats(9, 2));
  timeline.ObserveStats(2'000'000'000, Stats(12, 3));
  timeline.ObserveStream(2'000'000'000, first_metrics);
  const auto buckets = timeline.Buckets();
  if (buckets.empty() || buckets.back().concealed_delta != 3 ||
      buckets.back().underruns_delta != 1) {
    return Fail("receiver cumulative-counter deltas failed");
  }
  audioscope::Timeline telemetry_timeline;
  auto telemetry_first = Stats(0, 0);
  telemetry_first.ssrc = 0;
  telemetry_first.rx_pkts = 100;
  telemetry_first.lost = 5;
  telemetry_timeline.ObserveStats(1'000'000'000, telemetry_first);
  auto telemetry_second = telemetry_first;
  telemetry_second.t_mono_ns = 2'000'000'000;
  telemetry_second.rx_pkts = 195;
  telemetry_second.lost = 10;
  telemetry_second.reordered = 6;
  telemetry_second.duplicates = 7;
  telemetry_second.jitter_us = 321;
  telemetry_timeline.ObserveStats(2'000'000'000, telemetry_second);
  const auto telemetry_buckets = telemetry_timeline.Buckets();
  const auto& telemetry_bucket = telemetry_buckets.back();
  if (telemetry_bucket.packets != 95 || telemetry_bucket.lost != 5 ||
      telemetry_bucket.reordered != 3 || telemetry_bucket.duplicates != 3 ||
      telemetry_bucket.packet_rate != 95 || telemetry_bucket.loss_percent != 5 ||
      telemetry_bucket.jitter_us != 321) {
    return Fail("unmatched receiver network deltas failed");
  }
  for (std::int64_t second = 3; second <= 7; ++second) {
    timeline.ObserveStream(second * 1'000'000'000, first_metrics);
  }
  if (timeline.Buckets().size() != 3) {
    return Fail("timeline capacity eviction failed");
  }
  audioscope::Timeline ordered_first;
  audioscope::Timeline ordered_second;
  auto stats_a = Stats(1, 0);
  stats_a.name = "a";
  stats_a.ssrc = 10;
  auto stats_b = Stats(2, 1);
  stats_b.name = "b";
  stats_b.ssrc = 20;
  ordered_first.ObserveStats(1'000'000'000, stats_b);
  ordered_first.ObserveStats(1'000'000'000, stats_a);
  ordered_second.ObserveStats(1'000'000'000, stats_a);
  ordered_second.ObserveStats(1'000'000'000, stats_b);
  if (ordered_first.SerializeBuckets() != ordered_second.SerializeBuckets() ||
      ordered_first.SerializeSnapshot() != ordered_second.SerializeSnapshot()) {
    return Fail("equivalent timelines do not serialize in canonical order");
  }

  const auto streamed_path =
      std::filesystem::temp_directory_path() / ("audioscope-streamed-" + std::to_string(getpid()));
  {
    audioscope::Timeline long_timeline;
    audioscope::LiveJsonlSink sink(streamed_path);
    for (std::int64_t second = 0; second < 3'605; ++second) {
      auto metrics = first_metrics;
      metrics.received_unique = static_cast<std::uint64_t>(second + 1);
      metrics.expected = metrics.received_unique;
      long_timeline.ObserveStream(second * 1'000'000'000, metrics);
      sink.WriteBuckets(
          long_timeline.BucketsInRange(second * 1'000'000'000, (second + 1) * 1'000'000'000));
    }
    std::ifstream visible(streamed_path);
    std::size_t visible_lines = 0;
    for (std::string line; std::getline(visible, line);) ++visible_lines;
    if (visible_lines != 3'605 || long_timeline.Buckets().size() != 3'600) {
      return Fail("streaming JSONL did not survive timeline retention eviction");
    }
  }
  std::filesystem::remove(streamed_path);

  audioscope::StatsWorker worker(0);
  worker.Start();
  const int sender = socket(AF_INET, SOCK_DGRAM, 0);
  sockaddr_in destination{.sin_family = AF_INET,
                          .sin_port = htons(worker.bound_port()),
                          .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)}};
  const std::string malformed = "bad-json";
  sendto(sender, malformed.data(), malformed.size(), 0,
         reinterpret_cast<const sockaddr*>(&destination), sizeof(destination));
  sendto(sender, valid.data(), valid.size(), 0, reinterpret_cast<const sockaddr*>(&destination),
         sizeof(destination));
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  close(sender);
  audioscope::ReceiverStats received;
  const bool received_valid = worker.TryPop(received);
  worker.Stop();
  if (worker.running() || worker.malformed() != 1 || !received_valid ||
      received.name != "pi-left") {
    return Fail("stats worker did not stop cleanly");
  }
  return 0;
}
