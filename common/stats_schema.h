// This module names every field in the shared SyncStream telemetry contract.
// Producers and AudioScope consumers use these constants to avoid schema
// spelling drift. The values match P1 section 10 and describe version 1
// receiver reports.
#ifndef SYNCSTREAM_COMMON_STATS_SCHEMA_H_
#define SYNCSTREAM_COMMON_STATS_SCHEMA_H_

#include <cstdint>
#include <string_view>

namespace syncstream::stats {

inline constexpr std::uint32_t kVersion = 1;
inline constexpr std::string_view kV = "v";
inline constexpr std::string_view kMonotonicTimeNs = "t_mono_ns";
inline constexpr std::string_view kName = "name";
inline constexpr std::string_view kSsrc = "ssrc";
inline constexpr std::string_view kReceivedPackets = "rx_pkts";
inline constexpr std::string_view kLost = "lost";
inline constexpr std::string_view kReordered = "reordered";
inline constexpr std::string_view kDuplicate = "dup";
inline constexpr std::string_view kJitterRfc3550Us = "jitter_rfc3550_us";
inline constexpr std::string_view kBufferMs = "buffer_ms";
inline constexpr std::string_view kTargetMs = "target_ms";
inline constexpr std::string_view kConcealedFrames = "concealed_frames";
inline constexpr std::string_view kUnderruns = "underruns";
inline constexpr std::string_view kClockOffsetNs = "clock_offset_ns";
inline constexpr std::string_view kClockDriftPpb = "clock_drift_ppb";
inline constexpr std::string_view kSyncRttUs = "sync_rtt_us";
inline constexpr std::string_view kSyncOk = "sync_ok";
inline constexpr std::string_view kAsrcRatio = "asrc_ratio";
inline constexpr std::string_view kPlayErrorUs = "play_err_us";

} // namespace syncstream::stats

#endif // SYNCSTREAM_COMMON_STATS_SCHEMA_H_
