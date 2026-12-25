#pragma once

#include "Core/Types.h"
#include "Engine/RuleCodec.h"

#include <functional>
#include <string>
#include <vector>

namespace sdk {

enum class SyntaxCheckStatus {
    Success,
    Warning,
    Error,
};

struct SyntaxCheckResult {
    std::string filePath;
    SyntaxCheckStatus status = SyntaxCheckStatus::Success;
    std::vector<std::string> warnings;
    std::vector<std::string> errors;
};

using ScanProgressCallback = std::function<void(int percent, const std::string& ruleName)>;

class YaraScanner {
public:
    YaraScanner();
    ~YaraScanner();

    YaraScanner(const YaraScanner&) = delete;
    YaraScanner& operator=(const YaraScanner&) = delete;

    // Validate YARA rule syntax (compatible with `obf_yara check` and `check_detail`)
    SyntaxCheckResult CheckRuleSyntax(const std::string& rulePath);

    // Scan a collected evidence directory with a single decoded rule
    RuleScanResult ScanSingleRule(const DecodedRuleFile& rule, const std::string& collectDir);

    // Scan all selected rules in rulesDir against collectDir and populate DiagnosisReport
    ExitCode ScanAllRules(const std::string& rulesDir,
                          const std::vector<std::string>& selectedRuleNames,
                          const std::string& collectDir,
                          const SystemProfile& sysProfile,
                          const std::string& outputPrefix,
                          DiagnosisReport& reportOut,
                          ScanProgressCallback progressCb = nullptr);

private:
    bool initialized_ = false;
};

} // namespace sdk
