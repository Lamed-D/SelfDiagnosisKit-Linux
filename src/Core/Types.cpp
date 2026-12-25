#include "Core/Types.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <regex>
#include <sstream>
#include <sys/statvfs.h>

namespace sdk {

const char* ExitCodeMessage(ExitCode code) {
    switch (code) {
        case ExitCode::Ok:                      return "OK";
        case ExitCode::NeedRootPrivilege:       return "need root privilege";
        case ExitCode::SystemNotSupported:      return "system not support";
        case ExitCode::ConfigDirNotExist:       return "configuration directory not exist";
        case ExitCode::ConfigFileNotExist:      return "configuration file for collecting not exist";
        case ExitCode::InsufficientStorage:     return "insufficient storage space";
        case ExitCode::Reserved6:               return "reserved";
        case ExitCode::CompressionError:        return "result compression error";
        case ExitCode::UserCancelled:           return "user intentionally cancelled";
        case ExitCode::CompressionToolNotFound: return "compression tool not found";
        case ExitCode::HashNotCalculated:       return "hash not calculated";
        case ExitCode::YaraNotSupported:        return "yara not supported";
        case ExitCode::YaraModuleNotExist:      return "yara module not exist";
        case ExitCode::YaraRuleNotExist:        return "yara rule not exist";
        case ExitCode::RuleDecodingToolMissing: return "yara rule decoding tool not exist";
        case ExitCode::YaraError:               return "yara error";
    }
    return "unknown error";
}

const char* RiskLevelKorean(RiskLevel level) {
    switch (level) {
        case RiskLevel::Normal:  return "정상";
        case RiskLevel::Warning: return "주의";
        case RiskLevel::Serious: return "심각";
    }
    return "정상";
}

const char* RiskLevelEnglish(RiskLevel level) {
    switch (level) {
        case RiskLevel::Normal:  return "Normal";
        case RiskLevel::Warning: return "Warning";
        case RiskLevel::Serious: return "Serious";
    }
    return "Normal";
}

std::string Trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

std::string ToLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string EscapeHtml(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
            case '&':  out += "&amp;"; break;
            case '<':  out += "&lt;"; break;
            case '>':  out += "&gt;"; break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string EscapeJson(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string FormatTimestampNow(const char* fmt) {
    std::time_t now = std::time(nullptr);
    std::tm tmBuf{};
    localtime_r(&now, &tmBuf);
    char buf[64]{};
    std::strftime(buf, sizeof(buf), fmt, &tmBuf);
    return buf;
}

std::string FormatTimestampUtc(time_t t) {
    std::tm tmBuf{};
    gmtime_r(&t, &tmBuf);
    char buf[64]{};
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S UTC", &tmBuf);
    return buf;
}

std::string FormatTimestampCompactNow() {
    return FormatTimestampNow("%Y%m%d_%H%M%S");
}

std::vector<std::string> SplitString(const std::string& s, char delim) {
    std::vector<std::string> parts;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, delim)) {
        parts.push_back(item);
    }
    return parts;
}

bool IsRegexPattern(const std::string& pat, std::string& innerPattern, bool& caseInsensitive) {
    caseInsensitive = false;
    if (pat.size() >= 2 && pat.front() == '/') {
        if (pat.back() == '/') {
            innerPattern = pat.substr(1, pat.size() - 2);
            return true;
        }
        if (pat.size() >= 3 && pat[pat.size() - 2] == '/' &&
            (pat.back() == 'i' || pat.back() == 'I')) {
            innerPattern = pat.substr(1, pat.size() - 3);
            caseInsensitive = true;
            return true;
        }
    }
    return false;
}

bool MatchPattern(const std::string& text, const std::string& pattern) {
    if (pattern.empty()) return true;
    std::string inner;
    bool ci = false;
    if (IsRegexPattern(pattern, inner, ci)) {
        try {
            auto flags = std::regex::ECMAScript;
            if (ci) flags |= std::regex::icase;
            std::regex re(inner, flags);
            return std::regex_search(text, re);
        } catch (const std::regex_error&) {
            // Fallback to literal substring if regex syntax is unsupported by std::regex
            return text.find(inner) != std::string::npos;
        }
    }
    return text.find(pattern) != std::string::npos;
}

bool ValidatePasswordPolicy(const std::string& pw, std::string& reason) {
    if (pw.size() < 10) {
        reason = "암호는 최소 10자리 이상이어야 합니다.";
        return false;
    }
    bool hasAlpha = false;
    bool hasDigit = false;
    bool hasSpecial = false;
    for (unsigned char c : pw) {
        if (std::isalpha(c)) hasAlpha = true;
        else if (std::isdigit(c)) hasDigit = true;
        else if (std::ispunct(c)) hasSpecial = true;
    }
    if (!hasAlpha || !hasDigit || !hasSpecial) {
        reason = "암호는 영문자, 숫자, 특수문자를 각각 최소 1개 이상 포함해야 합니다.";
        return false;
    }
    reason.clear();
    return true;
}

uint64_t GetAvailableDiskBytes(const std::string& path) {
    struct statvfs st{};
    if (statvfs(path.c_str(), &st) != 0) {
        return 0;
    }
    return static_cast<uint64_t>(st.f_bavail) * static_cast<uint64_t>(st.f_frsize);
}

} // namespace sdk
