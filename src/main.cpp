#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string_view>
#include <thread>

#include "capture.h"
#include "correlator.h"
#include "jsonl_sink.h"
#include "rtp_parser.h"
#include "stats_ingest.h"
#include "stream_table.h"
#include "timeline.h"
#include "tui.h"

namespace {

std::atomic<bool> interrupted{false};

void HandleSignal(int) { interrupted.store(true); }

struct Options {
  std::filesystem::path capture;
  std::string interface;
  std::filesystem::path output;
  std::uint16_t media_port = 46000;
  std::uint16_t stats_port = 46010;
  std::uint32_t clock_rate_hz = 48'000;
  bool no_tui = false;
  bool m2_requested = false;
};

void Usage(std::ostream& out) {
  out << "usage: audioscope live (-i INTERFACE | -r CAPTURE.pcap) [-p PORT] "
         "[--stats-port PORT] [-o SESSION.jsonl] [--clock-rate HZ] [--no-tui]\n"
         "       audioscope report SESSION.jsonl -o REPORT_DIR\n";
}

int RunReport(int argc, char** argv) {
  if (argc != 5 || std::string_view(argv[1]) != "report" || std::string_view(argv[3]) != "-o") {
    throw std::invalid_argument("report requires SESSION.jsonl -o REPORT_DIR");
  }
  const std::filesystem::path session(argv[2]);
  if (!std::filesystem::is_regular_file(session)) {
    throw std::invalid_argument("session file does not exist: " + session.string());
  }
  const pid_t child = fork();
  if (child < 0) throw std::runtime_error("could not start report generator");
  if (child == 0) {
    execlp("python3", "python3", AUDIOSCOPE_REPORT_SCRIPT, session.c_str(), "-o", argv[4],
           static_cast<char*>(nullptr));
    _exit(127);
  }
  int status = 0;
  if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    throw std::runtime_error("report generator failed");
  }
  return 0;
}

std::uint16_t Port(const char* text, std::string_view name) {
  const auto value = std::stoul(text);
  if (value == 0 || value > 65'535) throw std::invalid_argument(std::string(name) + " invalid");
  return static_cast<std::uint16_t>(value);
}

Options ParseOptions(int argc, char** argv) {
  if (argc < 2 || std::string_view(argv[1]) != "live") {
    throw std::invalid_argument("expected the 'live' command");
  }
  Options options;
  for (int i = 2; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--no-tui") {
      options.no_tui = true;
      options.m2_requested = true;
      continue;
    }
    if (i + 1 >= argc) throw std::invalid_argument("missing value after " + std::string(arg));
    if (arg == "-r")
      options.capture = argv[++i];
    else if (arg == "-i") {
      options.interface = argv[++i];
      options.m2_requested = true;
    } else if (arg == "-o")
      options.output = argv[++i];
    else if (arg == "-p")
      options.media_port = Port(argv[++i], "media port");
    else if (arg == "--stats-port") {
      options.stats_port = Port(argv[++i], "stats port");
      options.m2_requested = true;
    } else if (arg == "--clock-rate") {
      const auto value = std::stoull(argv[++i]);
      if (value == 0 || value > std::numeric_limits<std::uint32_t>::max())
        throw std::invalid_argument("RTP clock rate invalid");
      options.clock_rate_hz = static_cast<std::uint32_t>(value);
    } else
      throw std::invalid_argument("unknown argument: " + std::string(arg));
  }
  if (options.capture.empty() == options.interface.empty())
    throw std::invalid_argument("choose exactly one of -r CAPTURE or -i INTERFACE");
  if (!options.capture.empty() && !std::filesystem::is_regular_file(options.capture))
    throw std::invalid_argument("capture file does not exist: " + options.capture.string());
  return options;
}

void PrintSummary(const audioscope::StreamMetrics& m) {
  std::cout << "SSRC 0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0')
            << m.ssrc << std::dec << std::nouppercase << std::setfill(' ')
            << ": expected=" << m.expected << " received=" << m.received_unique
            << " lost=" << m.lost << " reordered=" << m.reordered << " duplicates=" << m.duplicates
            << " jitter_us=" << std::fixed << std::setprecision(3) << m.jitter_us
            << " bitrate_kbps=" << m.bitrate_bps / 1000.0 << '\n';
}

void ProcessPacket(const audioscope::PacketEvent& event, audioscope::StreamTable& streams,
                   audioscope::Timeline& timeline, bool timeline_enabled) {
  const auto frame = std::span<const std::byte>(event.bytes.data(), event.size);
  if (const auto packet = audioscope::RtpParser::ParseEthernet(frame)) {
    streams.AddPacket(*packet, event.arrival_ns);
    if (timeline_enabled) {
      for (const auto& metrics : streams.Metrics()) {
        if (metrics.ssrc == packet->ssrc) timeline.ObserveStream(event.arrival_ns, metrics);
      }
    }
  }
}

int RunOffline(const Options& options) {
  audioscope::StreamTable streams(options.clock_rate_hz);
  audioscope::Timeline timeline;
  const bool interactive = !options.no_tui && isatty(STDIN_FILENO);
  const bool timeline_enabled = options.m2_requested || interactive;
  audioscope::OfflineCapture capture(options.capture, options.media_port);
  capture.ForEachPacket([&](std::int64_t arrival_ns, std::span<const std::byte> frame) {
    audioscope::PacketEvent event{.arrival_ns = arrival_ns, .size = frame.size()};
    if (event.size > event.bytes.size()) event.size = event.bytes.size();
    std::copy_n(frame.begin(), event.size, event.bytes.begin());
    ProcessPacket(event, streams, timeline, timeline_enabled);
  });
  const auto metrics = streams.Metrics();
  if (metrics.empty()) throw std::runtime_error("capture contained no valid RTP streams");
  if (interactive) {
    audioscope::RunDashboard(
        [&] {
          return audioscope::DashboardModel{.source = options.capture.string(),
                                            .stream_count = metrics.size(),
                                            .buckets = timeline.Buckets()};
        },
        [] {}, [&] { std::ofstream("snapshot.json") << timeline.SerializeSnapshot(); });
  }
  if (!options.output.empty()) {
    std::string prefix = timeline_enabled ? timeline.SerializeBuckets() : "";
    if (timeline_enabled) {
      audioscope::Correlator correlator;
      const auto buckets = timeline.Buckets();
      const auto close_time = buckets.empty() ? 0 : buckets.back().t_mono_ns + 1'000'000'000;
      for (const auto& anomaly : correlator.ProcessClosed(buckets, close_time)) {
        prefix += audioscope::SerializeAnomaly(anomaly) + '\n';
      }
    }
    audioscope::WriteJsonl(options.output, metrics, prefix);
  }
  for (const auto& metric : metrics) PrintSummary(metric);
  return 0;
}

int RunLive(const Options& options) {
  audioscope::StreamTable streams(options.clock_rate_hz);
  audioscope::Timeline timeline;
  audioscope::Correlator correlator;
  audioscope::LiveCapture capture(options.interface, options.media_port);
  audioscope::StatsWorker stats(options.stats_port);
  std::unique_ptr<audioscope::LiveJsonlSink> sink;
  if (!options.output.empty()) sink = std::make_unique<audioscope::LiveJsonlSink>(options.output);
  const auto start = std::chrono::steady_clock::now();
  auto emitted_before_ns =
      std::chrono::duration_cast<std::chrono::nanoseconds>(start.time_since_epoch()).count() /
      1'000'000'000 * 1'000'000'000;
  capture.Start();
  stats.Start();
  auto tick = [&] {
    audioscope::PacketEvent packet;
    while (capture.TryPop(packet)) ProcessPacket(packet, streams, timeline, true);
    audioscope::ReceiverStats receiver;
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
    while (stats.TryPop(receiver)) timeline.ObserveStats(now_ns, receiver);
    const auto current_second_ns = now_ns / 1'000'000'000 * 1'000'000'000;
    if (sink && current_second_ns > emitted_before_ns) {
      const auto closed = timeline.BucketsInRange(emitted_before_ns, current_second_ns);
      sink->WriteBuckets(closed);
      sink->WriteAnomalies(correlator.ProcessClosed(closed, current_second_ns));
      emitted_before_ns = current_second_ns;
    } else if (current_second_ns > emitted_before_ns) {
      const auto closed = timeline.BucketsInRange(emitted_before_ns, current_second_ns);
      static_cast<void>(correlator.ProcessClosed(closed, current_second_ns));
      emitted_before_ns = current_second_ns;
    }
  };
  auto model = [&] {
    tick();
    return audioscope::DashboardModel{
        .source = "if:" + options.interface,
        .elapsed_seconds = std::chrono::duration_cast<std::chrono::seconds>(
                               std::chrono::steady_clock::now() - start)
                               .count(),
        .stream_count = streams.Metrics().size(),
        .capture = capture.counters(),
        .stats_queue_drops = stats.queue_drops(),
        .malformed_stats = stats.malformed(),
        .buckets = timeline.Buckets(),
        .anomalies = correlator.Anomalies()};
  };
  if (options.no_tui) {
    std::signal(SIGINT, HandleSignal);
    while (!interrupted.load()) {
      tick();
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
  } else {
    audioscope::RunDashboard(
        model, tick, [&] { std::ofstream("snapshot.json") << timeline.SerializeSnapshot(); });
  }
  stats.Stop();
  capture.Stop();
  tick();
  const auto metrics = streams.Metrics();
  if (sink) {
    const auto final_buckets =
        timeline.BucketsInRange(emitted_before_ns, std::numeric_limits<std::int64_t>::max());
    sink->WriteBuckets(final_buckets);
    sink->WriteAnomalies(correlator.ProcessClosed(
        final_buckets, final_buckets.empty() ? emitted_before_ns
                                             : final_buckets.back().t_mono_ns + 1'000'000'000));
    sink->WriteSummaries(metrics);
  }
  const auto counters = capture.counters();
  std::cout << "capture ps_recv=" << counters.ps_recv << " ps_drop=" << counters.ps_drop
            << " ps_ifdrop=" << counters.ps_ifdrop << " packet_queue_drops=" << counters.queue_drops
            << " stats_queue_drops=" << stats.queue_drops()
            << " malformed_stats=" << stats.malformed() << '\n';
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    if (argc > 1 && std::string_view(argv[1]) == "report") return RunReport(argc, argv);
    const auto options = ParseOptions(argc, argv);
    return options.interface.empty() ? RunOffline(options) : RunLive(options);
  } catch (const std::exception& error) {
    Usage(std::cerr);
    std::cerr << "audioscope: " << error.what() << '\n';
    return 1;
  }
}
