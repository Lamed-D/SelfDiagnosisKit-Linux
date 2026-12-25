#pragma once

#include <cstdint>
#include <ctime>
#include <string>
#include <vector>

namespace sdk {

// Exit codes matching Linux Hacking Diagnosis Tool specification (Manual Table 5)
enum class ExitCode : int {
    Ok                      = 0,
    NeedRootPrivilege       = 1,
    SystemNotSupported      = 2,
    ConfigDirNotExist       = 3,
    ConfigFileNotExist      = 4,
    InsufficientStorage     = 5,
    Reserved6               = 6,
    CompressionError        = 7,
    UserCancelled           = 8,
    CompressionToolNotFound = 9,
    HashNotCalculated       = 10,
    YaraNotSupported        = 11,
    YaraModuleNotExist      = 12,
    YaraRuleNotExist        = 13,
    RuleDecodingToolMissing = 14,
    YaraError               = 15,
};

const char* ExitCodeMessage(ExitCode code);

enum class RiskLevel : int {
    Normal  = 0,
    Warning = 1,
    Serious = 2,
};

const char* RiskLevelKorean(RiskLevel level);
const char* RiskLevelEnglish(RiskLevel level);

struct AccountInfo {
    std::string username;
    uint32_t uid = 0;
    uint32_t gid = 0;
    std::string groupName;
    std::string homeDir;
    std::string shell;
};

struct SystemProfile {
    std::string distroId;       // ubuntu, kali, centos, redhat, rocky, amazon, oracle
    std::string osPrettyName;
    std::string kernelRelease;
    std::string arch;
    std::string hostname;
    std::string ipAddress;
    std::string loginAccount;
    std::string timezone;
    std::string collectTime;
    std::string analysisTime;
    std::vector<AccountInfo> accounts;
};

struct RuleMeta {
    std::string filePath;
    std::string fileName;
    std::string ruleName;
    std::string title;
    std::string desc;
    std::string author;
    std::string date;
    std::string exportTpl;
    std::string moduleName; // "", "lineparse", "utmp"
    std::string target;
    std::string filenamePattern;
    int score = 0;          // 0=normal, 1=warning, 2=serious
};

struct MatchFinding {
    std::string filePath;
    std::string fileName;
    uint64_t offset = 0;
    uint64_t lineNumber = 0;
    std::string identifier;
    std::string matchedData;
    std::string configFile;
    std::string renderedExport;
};

struct RuleScanResult {
    RuleMeta meta;
    bool matched = false;
    bool hadError = false;
    std::string errorMessage;
    std::vector<MatchFinding> findings;
};

struct CorrelationItem {
    std::string category;     // "IPv4", "Executable", "Account", "SuspiciousPath"
    std::string indicator;
    std::vector<std::string> rules;
    std::vector<std::string> files;
};

struct DiagnosisReport {
    SystemProfile system;
    std::string collectDir;
    std::string outputPrefix;
    int totalRules = 0;
    int normalCount = 0;
    int warningCount = 0;
    int seriousCount = 0;
    int errorCount = 0;
    RiskLevel overallLevel = RiskLevel::Normal;
    std::vector<RuleScanResult> results;
    std::vector<CorrelationItem> correlations;
};

// Common string & formatting utilities
std::string Trim(const std::string& s);
std::string ToLower(std::string s);
std::string EscapeHtml(const std::string& s);
std::string EscapeJson(const std::string& s);
std::string FormatTimestampNow(const char* fmt = "%Y-%m-%d %H:%M:%S");
std::string FormatTimestampUtc(time_t t);
std::string FormatTimestampCompactNow();
std::vector<std::string> SplitString(const std::string& s, char delim);
bool IsRegexPattern(const std::string& pat, std::string& innerPattern, bool& caseInsensitive);
bool MatchPattern(const std::string& text, const std::string& pattern);
bool ValidatePasswordPolicy(const std::string& pw, std::string& reason);
uint64_t GetAvailableDiskBytes(const std::string& path);

} // namespace sdk
