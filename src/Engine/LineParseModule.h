#pragma once

#include "Core/Types.h"

#include <cstdint>
#include <string>
#include <vector>

namespace sdk {

// Linux custom YARA module: lineparse
// Implements:
//   - lineparse.SearchLine(pattern)
//   - lineparse.SearchLine(pattern1, pattern2)
//   - lineparse.CountInSecond(count, seconds, pattern)
//   - lineparse.CheckAnonymousFTP(daemonPattern)
class LineParseModule {
public:
    static int64_t SearchLine(const std::string& filePath,
                              const std::string& displayPath,
                              const std::string& pattern1,
                              const std::string& pattern2,
                              bool hasSecondPattern,
                              std::vector<MatchFinding>& findingsOut);

    static int64_t CountInSecond(const std::string& filePath,
                                 const std::string& displayPath,
                                 int64_t thresholdCount,
                                 int64_t windowSeconds,
                                 const std::string& pattern,
                                 std::vector<MatchFinding>& findingsOut);

    static int64_t CheckAnonymousFTP(const std::string& filePath,
                                     const std::string& displayPath,
                                     const std::string& collectRoot,
                                     const std::string& daemonPattern,
                                     std::vector<MatchFinding>& findingsOut);

    // Render export template using [PATH], [PAHT], [FILENAME], [OFFSET], [IDENTIFIER],
    // [DATA], [LINEOFFSET], [CONFIGFILE]
    static std::string RenderExport(const std::string& exportTpl, const MatchFinding& f);
};

} // namespace sdk
