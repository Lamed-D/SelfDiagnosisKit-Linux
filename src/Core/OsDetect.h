#pragma once

#include "Core/Types.h"

#include <string>

namespace sdk {

// Detect Linux distribution (ubuntu/kali/centos/redhat/rocky/amazon/oracle),
// host metadata, IPv4, timezone, and /etc/passwd account inventory.
SystemProfile DetectSystemProfile(const std::string& distroOverride = "");

// Parse /etc/passwd and /etc/group from either live host or collected NonVolatile/etc/passwd
std::vector<AccountInfo> LoadAccountsFromPasswd(const std::string& passwdPath,
                                                const std::string& groupPath = "");

// Check kernel version >= 2.6.32 for YARA compatibility
bool CheckKernelSupported(std::string& kernelVersionOut);

} // namespace sdk
