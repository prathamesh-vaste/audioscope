#include "tui.h"

#include <atomic>
#include <chrono>
#include <ftxui/component/component.hpp>
#include <ftxui/component/screen_interactive.hpp>
#include <ftxui/dom/elements.hpp>
#include <sstream>
#include <thread>

#include "dashboard_format.h"

namespace audioscope {
namespace {

std::string Spark(const std::vector<Bucket>& buckets, char metric) {
  static constexpr const char* levels[] = {"▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"};
  std::string result;
  const std::size_t begin = buckets.size() > 60 ? buckets.size() - 60 : 0;
  for (std::size_t index = begin; index < buckets.size(); ++index) {
    double value = metric == 'l'   ? buckets[index].loss_percent
                   : metric == 'j' ? buckets[index].jitter_us / 1000.0
                                   : buckets[index].buffer_ms / 25.0;
    result += levels[std::min<std::size_t>(7, static_cast<std::size_t>(std::max(0.0, value)))];
  }
  return result;
}

}  // namespace

void RunDashboard(const ModelCallback& model_callback, const TickCallback& tick,
                  const SnapshotCallback& snapshot) {
  using namespace ftxui;
  auto screen = ScreenInteractive::Fullscreen();
  std::atomic<bool> refresh{true};
  bool paused = false;
  DashboardModel model = model_callback();
  auto renderer = Renderer([&] {
    if (!paused) model = model_callback();
    Elements rows;
    rows.push_back(text(FormatDashboardTableHeader()) | bold);
    std::map<std::pair<std::uint32_t, std::string>, Bucket> latest;
    for (const auto& bucket : model.buckets) latest[{bucket.ssrc, bucket.name}] = bucket;
    for (const auto& item : latest) {
      const auto& b = item.second;
      auto row = text(FormatDashboardTableRow(b));
      if (b.underruns_delta || b.loss_percent >= 8)
        row = row | color(Color::Red);
      else if (b.loss_percent >= 2 || b.concealed_delta ||
               (b.target_ms > 0 && b.buffer_ms < b.target_ms * 0.5))
        row = row | color(Color::Yellow);
      rows.push_back(row);
    }
    rows.push_back(separator());
    rows.push_back(text("loss " + Spark(model.buckets, 'l')));
    rows.push_back(text("jitter " + Spark(model.buckets, 'j')));
    rows.push_back(text("buffer " + Spark(model.buckets, 'b')));
    rows.push_back(separator());
    rows.push_back(text("ALERTS") | bold);
    const std::size_t alert_begin = model.anomalies.size() > 6 ? model.anomalies.size() - 6 : 0;
    for (std::size_t index = alert_begin; index < model.anomalies.size(); ++index) {
      const auto& anomaly = model.anomalies[index];
      std::ostringstream alert;
      alert << anomaly.severity << ' ' << AnomalyTypeName(anomaly.type) << " 0x" << std::hex
            << std::uppercase << anomaly.ssrc << std::dec;
      if (anomaly.cause) {
        alert << " <- " << AnomalyTypeName(anomaly.cause->type)
              << " delta=" << anomaly.cause->delta_ms << "ms";
      }
      auto line = text(alert.str());
      line = line | color(anomaly.severity == "crit" ? Color::Red : Color::Yellow);
      rows.push_back(line);
    }
    std::ostringstream header;
    header << "AudioScope | " << model.source << " | " << model.elapsed_seconds
           << "s | streams:" << model.stream_count << " | pcap drop:" << model.capture.ps_drop
           << " | queue drop:" << model.capture.queue_drops + model.stats_queue_drops
           << " | malformed stats:" << model.malformed_stats << (paused ? " | PAUSED" : "");
    return vbox({text(header.str()) | bold, separator(), vbox(std::move(rows)), separator(),
                 text("q quit · p pause · s snapshot.json")}) |
           border;
  });
  auto component = CatchEvent(renderer, [&](Event event) {
    if (event == Event::Character('q')) {
      screen.ExitLoopClosure()();
      return true;
    }
    if (event == Event::Character('p')) {
      paused = !paused;
      return true;
    }
    if (event == Event::Character('s')) {
      snapshot();
      return true;
    }
    if (event == Event::Custom) {
      tick();
      return true;
    }
    return false;
  });
  std::thread timer([&] {
    while (refresh) {
      std::this_thread::sleep_for(std::chrono::milliseconds(250));
      screen.PostEvent(Event::Custom);
    }
  });
  screen.Loop(component);
  refresh = false;
  timer.join();
}

}  // namespace audioscope
