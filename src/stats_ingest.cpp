#include "stats_ingest.h"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <stdexcept>

#include "common/stats_schema.h"
#include "third_party/json.hpp"

namespace audioscope {
namespace {
using Json = nlohmann::json;

template <typename T>
T Required(const Json& value, std::string_view key) {
  return value.at(std::string(key)).get<T>();
}
}  // namespace

std::optional<ReceiverStats> ParseReceiverStats(std::string_view datagram) noexcept {
  try {
    const Json value = Json::parse(datagram);
    using namespace syncstream::stats;
    if (Required<std::uint32_t>(value, kV) != kVersion) {
      return std::nullopt;
    }
    return ReceiverStats{
        .t_mono_ns = Required<std::int64_t>(value, kMonotonicTimeNs),
        .name = Required<std::string>(value, kName),
        .ssrc = Required<std::uint32_t>(value, kSsrc),
        .rx_pkts = Required<std::uint64_t>(value, kReceivedPackets),
        .lost = Required<std::uint64_t>(value, kLost),
        .reordered = Required<std::uint64_t>(value, kReordered),
        .duplicates = Required<std::uint64_t>(value, kDuplicate),
        .jitter_us = Required<double>(value, kJitterRfc3550Us),
        .buffer_ms = Required<double>(value, kBufferMs),
        .target_ms = Required<double>(value, kTargetMs),
        .concealed_frames = Required<std::uint64_t>(value, kConcealedFrames),
        .underruns = Required<std::uint64_t>(value, kUnderruns),
        .clock_offset_ns = Required<std::int64_t>(value, kClockOffsetNs),
        .clock_drift_ppb = Required<double>(value, kClockDriftPpb),
        .sync_rtt_us = Required<double>(value, kSyncRttUs),
        .sync_ok = Required<bool>(value, kSyncOk),
        .asrc_ratio = Required<double>(value, kAsrcRatio),
        .play_err_us = Required<double>(value, kPlayErrorUs),
    };
  } catch (...) {
    return std::nullopt;
  }
}

StatsWorker::StatsWorker(std::uint16_t port) : port_(port) {}
StatsWorker::~StatsWorker() { Stop(); }

void StatsWorker::Start() {
  if (running_.exchange(true)) return;
  socket_ = socket(AF_INET, SOCK_DGRAM, 0);
  if (socket_ < 0) {
    running_ = false;
    throw std::runtime_error("could not create stats socket");
  }
  timeval timeout{.tv_sec = 0, .tv_usec = 100'000};
  setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  sockaddr_in address{
      .sin_family = AF_INET, .sin_port = htons(port_), .sin_addr = {.s_addr = INADDR_ANY}};
  if (bind(socket_, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
    close(socket_);
    socket_ = -1;
    running_ = false;
    throw std::runtime_error("could not bind stats UDP port");
  }
  socklen_t length = sizeof(address);
  if (getsockname(socket_, reinterpret_cast<sockaddr*>(&address), &length) == 0) {
    bound_port_ = ntohs(address.sin_port);
  }
  thread_ = std::thread(&StatsWorker::Run, this);
}

void StatsWorker::Stop() noexcept {
  if (!running_.exchange(false)) return;
  if (socket_ >= 0) shutdown(socket_, SHUT_RDWR);
  if (thread_.joinable()) thread_.join();
  if (socket_ >= 0) close(socket_);
  socket_ = -1;
  bound_port_ = 0;
}

void StatsWorker::Run() noexcept {
  std::array<char, 4096> buffer{};
  while (running_) {
    const auto count = recv(socket_, buffer.data(), buffer.size(), 0);
    if (count <= 0) continue;
    auto stats =
        ParseReceiverStats(std::string_view(buffer.data(), static_cast<std::size_t>(count)));
    if (!stats) {
      malformed_.fetch_add(1);
      continue;
    }
    queue_.TryPush(std::move(*stats));
  }
}

}  // namespace audioscope
