#pragma once

#include "Core/Types.h"

#include <string>

namespace sdk {

struct ReportArtifacts {
    std::string htmlPath;
    std::string jsonPath;
    std::string txtPath;
    std::string yaraLogPath;
};

class ReportGenerator {
public:
    static bool WriteAll(const DiagnosisReport& report,
                         const std::string& outputDir,
                         ReportArtifacts& outPaths,
                         std::string& errMsg);

    static bool WriteHtmlReport(const DiagnosisReport& report, const std::string& path);
    static bool WriteJsonReport(const DiagnosisReport& report, const std::string& path);
    static bool WriteTextReport(const DiagnosisReport& report, const std::string& path);
    static bool WriteYaraLog(const DiagnosisReport& report, const std::string& path);
};

} // namespace sdk
