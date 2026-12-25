#pragma once

#include "Core/Types.h"

#include <cstdint>
#include <string>
#include <vector>

namespace sdk {

struct UtmpRecordView {
    std::string type;
    std::string pid;
    std::string terminal;
    std::string id;
    std::string user;
    std::string host;
    std::string terminationStatus;
    std::string exitStatus;
    std::string session;
    std::string timeUtc;
    std::string address;
    uint64_t recordOffset = 0;
};

// Linux custom YARA module: utmp (parses binary utmp/wtmp/btmp 384-byte Linux records)
// Implements:
//   - utmp.count("field:value", ...) up to 12 AND conditions
class UtmpModule {
public:
    static constexpr size_t kLinuxUtmpRecordSize = 384;

    static int64_t Count(const std::string& filePath,
                         const std::string& displayPath,
                         const std::vector<std::string>& conditions,
                         const std::string& exportTpl,
                         std::vector<MatchFinding>& findingsOut);

    static std::string RenderExport(const std::string& exportTpl,
                                    const UtmpRecordView& rec,
                                    const std::string& displayPath,
                                    const std::string& fileName);
};

} // namespace sdk
