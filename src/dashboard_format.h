// This module formats fixed-width dashboard table rows independently of the terminal renderer.
// Receiver names are bounded with an ASCII ellipsis so numeric columns never shift off screen.
// Header and data rows share one deterministic column layout that can be regression tested.
#ifndef AUDIOSCOPE_SRC_DASHBOARD_FORMAT_H_
#define AUDIOSCOPE_SRC_DASHBOARD_FORMAT_H_

#include <string>

#include "timeline.h"

namespace audioscope {

[[nodiscard]] std::string FormatDashboardTableHeader();
[[nodiscard]] std::string FormatDashboardTableRow(const Bucket& bucket);

}  // namespace audioscope

#endif  // AUDIOSCOPE_SRC_DASHBOARD_FORMAT_H_
