#pragma once

#include <string>

namespace sdk {

// Runs comprehensive end-to-end self-verification of all core, collector,
// YARA (standard + lineparse + utmp + Base64 + syntax check), archive/crypto,
// and report subsystems. Returns 0 on complete pass, non-zero on failure.
int RunSelfTest(const std::string& logPath = "");

} // namespace sdk
