#include "dashboard_format.h"

#include <iomanip>
#include <sstream>

namespace audioscope {
namespace {

constexpr std::size_t kIdentityWidth = 20;

std::string Identity(const Bucket& bucket) {
  if (bucket.name.empty()) {
    std::ostringstream output;
    output << "0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0')
           << bucket.ssrc;
    return output.str();
  }
  if (bucket.name.size() <= kIdentityWidth) return bucket.name;
  return bucket.name.substr(0, kIdentityWidth - 3) + "...";
}

}  // namespace

std::string FormatDashboardTableHeader() {
  std::ostringstream output;
  output << std::left << std::setw(kIdentityWidth) << "SSRC / receiver" << std::right
         << std::setw(7) << "pkt/s" << std::setw(8) << "kbps" << std::setw(8) << "loss%"
         << std::setw(7) << "burst" << std::setw(11) << "jitter(us)" << std::setw(9) << "owd(ms)"
         << std::setw(14) << "buffer/tgt" << std::setw(7) << "conc" << std::setw(6) << "und";
  return output.str();
}

std::string FormatDashboardTableRow(const Bucket& bucket) {
  std::ostringstream buffer;
  buffer << std::fixed << std::setprecision(1) << bucket.buffer_ms << "/" << bucket.target_ms;
  std::ostringstream output;
  output << std::left << std::setw(kIdentityWidth) << Identity(bucket) << std::right << std::fixed
         << std::setprecision(1) << std::setw(7) << bucket.packet_rate << std::setw(8)
         << bucket.bitrate_bps / 1000 << std::setw(8) << bucket.loss_percent << std::setw(7)
         << bucket.max_burst << std::setw(11) << bucket.jitter_us << std::setw(9)
         << bucket.owd_deviation_ms << std::setw(14) << buffer.str() << std::setw(7)
         << bucket.concealed_delta << std::setw(6) << bucket.underruns_delta;
  return output.str();
}

}  // namespace audioscope
