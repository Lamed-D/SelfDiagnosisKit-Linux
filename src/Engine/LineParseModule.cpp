#include "Engine/LineParseModule.h"

#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <regex>

namespace sdk {

namespace fs = std::filesystem;

namespace {

void ReplaceAll(std::string& target, const std::string& from, const std::string& to) {
    if (from.empty()) return;
    size_t pos = 0;
    while ((pos = target.find(from, pos)) != std::string::npos) {
        target.replace(pos, from.size(), to);
        pos += to.size();
    }
}

// Parse log timestamp in supported formats:
//   1. "%b %d %H:%M:%S"           (e.g. "Mar  7 20:20:10" or "Mar 07 20:20:10")
//   2. "%Y-%m-%d %H:%M:%S"        (at start of line or after whitespace)
//   3. "%Y-%m-%dT%H:%M:%S"        (ISO-8601, journalctl short-iso / modern rsyslog)
bool ExtractLogTimestamp(const std::string& line, time_t& outEpoch) {
    std::tm tmBuf{};
    std::time_t now = std::time(nullptr);
    std::tm nowTm{};
    localtime_r(&now, &nowTm);

    // Format 1: syslog "%b %d %H:%M:%S" at start of line
    if (line.size() >= 15) {
        std::tm t1{};
        t1.tm_year = nowTm.tm_year;
        t1.tm_isdst = -1;
        char* end = strptime(line.c_str(), "%b %d %H:%M:%S", &t1);
        if (end != nullptr) {
            outEpoch = mktime(&t1);
            return outEpoch != static_cast<time_t>(-1);
        }
    }

    // Format 2 & 3: YYYY-MM-DD[ T]HH:MM:SS at start or after whitespace
    static const std::regex kIsoRe(R"((?:^|\s)(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2}))");
    std::smatch m;
    if (std::regex_search(line, m, kIsoRe)) {
        tmBuf.tm_year = std::stoi(m[1].str()) - 1900;
        tmBuf.tm_mon  = std::stoi(m[2].str()) - 1;
        tmBuf.tm_mday = std::stoi(m[3].str());
        tmBuf.tm_hour = std::stoi(m[4].str());
        tmBuf.tm_min  = std::stoi(m[5].str());
        tmBuf.tm_sec  = std::stoi(m[6].str());
        tmBuf.tm_isdst = -1;
        outEpoch = mktime(&tmBuf);
        return outEpoch != static_cast<time_t>(-1);
    }

    return false;
}

bool CheckVsftpdConfigAnonymous(const std::string& cfgPath) {
    std::ifstream ifs(cfgPath);
    if (!ifs) return false;
    static const std::regex kAnonEnableRe(R"(^\s*anonymous_enable\s*=\s*YES\b)", std::regex::icase);
    static const std::regex kProftpdAnonRe(R"(^\s*<Anonymous\b)", std::regex::icase);

    std::string line;
    while (std::getline(ifs, line)) {
        std::string t = Trim(line);
        if (t.empty() || t[0] == '#') continue;
        if (std::regex_search(t, kAnonEnableRe) || std::regex_search(t, kProftpdAnonRe)) {
            return true;
        }
    }
    return false;
}

std::string ResolveCollectedPath(const std::string& collectRoot, const std::string& absLinuxPath) {
    std::error_code ec;
    std::string rel = absLinuxPath;
    while (!rel.empty() && rel.front() == '/') rel.erase(rel.begin());
    fs::path p1 = fs::path(collectRoot) / "NonVolatile" / rel;
    if (fs::is_regular_file(p1, ec)) return p1.string();
    fs::path p2 = fs::path(collectRoot) / rel;
    if (fs::is_regular_file(p2, ec)) return p2.string();
    if (fs::is_regular_file(absLinuxPath, ec)) return absLinuxPath;
    return {};
}

} // namespace

int64_t LineParseModule::SearchLine(const std::string& filePath,
                                    const std::string& displayPath,
                                    const std::string& pattern1,
                                    const std::string& pattern2,
                                    bool hasSecondPattern,
                                    std::vector<MatchFinding>& findingsOut) {
    std::ifstream ifs(filePath, std::ios::binary);
    if (!ifs) return 0;

    std::string fileName = fs::path(filePath).filename().string();
    int64_t matchCount = 0;
    uint64_t lineNo = 0;
    uint64_t byteOffset = 0;
    std::string line;

    while (std::getline(ifs, line)) {
        ++lineNo;
        uint64_t curOffset = byteOffset;
        byteOffset += line.size() + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();

        if (!MatchPattern(line, pattern1)) continue;
        if (hasSecondPattern && !MatchPattern(line, pattern2)) continue;

        ++matchCount;
        if (findingsOut.size() < 200) {
            MatchFinding f;
            f.filePath   = displayPath;
            f.fileName   = fileName;
            f.offset     = curOffset;
            f.lineNumber = lineNo;
            f.identifier = hasSecondPattern ? (pattern1 + " && " + pattern2) : pattern1;
            f.matchedData = line.size() > 512 ? (line.substr(0, 512) + "...") : line;
            f.configFile  = "*No ConfigFile*";
            findingsOut.push_back(std::move(f));
        }
    }
    return matchCount;
}

int64_t LineParseModule::CountInSecond(const std::string& filePath,
                                       const std::string& displayPath,
                                       int64_t thresholdCount,
                                       int64_t windowSeconds,
                                       const std::string& pattern,
                                       std::vector<MatchFinding>& findingsOut) {
    if (thresholdCount <= 0) thresholdCount = 1;
    if (windowSeconds < 0) windowSeconds = 0;

    std::ifstream ifs(filePath, std::ios::binary);
    if (!ifs) return 0;

    std::string fileName = fs::path(filePath).filename().string();
    struct TimedHit {
        time_t epoch;
        uint64_t lineNo;
        uint64_t offset;
        std::string line;
    };

    std::deque<TimedHit> window;
    int64_t burstCount = 0;
    uint64_t lineNo = 0;
    uint64_t byteOffset = 0;
    std::string line;

    while (std::getline(ifs, line)) {
        ++lineNo;
        uint64_t curOffset = byteOffset;
        byteOffset += line.size() + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();

        if (!MatchPattern(line, pattern)) continue;

        time_t ts = 0;
        if (!ExtractLogTimestamp(line, ts)) {
            // Manual spec: skip lines without parseable timestamps
            continue;
        }

        window.push_back({ts, lineNo, curOffset, line});
        while (!window.empty() && (ts - window.front().epoch) > windowSeconds) {
            window.pop_front();
        }

        if (static_cast<int64_t>(window.size()) >= thresholdCount) {
            ++burstCount;
            if (findingsOut.size() < 200) {
                MatchFinding f;
                f.filePath    = displayPath;
                f.fileName    = fileName;
                f.offset      = curOffset;
                f.lineNumber  = lineNo;
                f.identifier  = pattern;
                f.matchedData = line.size() > 512 ? (line.substr(0, 512) + "...") : line;
                f.configFile  = "*No ConfigFile*";
                findingsOut.push_back(std::move(f));
            }
            window.clear(); // Start counting next distinct burst window
        }
    }

    return burstCount;
}

int64_t LineParseModule::CheckAnonymousFTP(const std::string& filePath,
                                           const std::string& displayPath,
                                           const std::string& collectRoot,
                                           const std::string& daemonPattern,
                                           std::vector<MatchFinding>& findingsOut) {
    std::ifstream ifs(filePath, std::ios::binary);
    if (!ifs) return 0;

    std::string fileName = fs::path(filePath).filename().string();
    static const std::regex kConfPathRe(R"((/[A-Za-z0-9._/\-]+\.conf)\b)");

    int64_t detected = 0;
    uint64_t lineNo = 0;
    uint64_t byteOffset = 0;
    std::string line;

    while (std::getline(ifs, line)) {
        ++lineNo;
        uint64_t curOffset = byteOffset;
        byteOffset += line.size() + 1;
        if (!line.empty() && line.back() == '\r') line.pop_back();

        if (!MatchPattern(line, daemonPattern)) continue;

        std::vector<std::string> candidateConfigs;
        std::smatch m;
        if (std::regex_search(line, m, kConfPathRe)) {
            candidateConfigs.push_back(m[1].str());
        }
        candidateConfigs.push_back("/etc/vsftpd.conf");
        candidateConfigs.push_back("/etc/vsftpd/vsftpd.conf");
        candidateConfigs.push_back("/etc/proftpd/proftpd.conf");
        candidateConfigs.push_back("/etc/proftpd.conf");

        for (const auto& cfg : candidateConfigs) {
            std::string resolved = ResolveCollectedPath(collectRoot, cfg);
            if (resolved.empty()) continue;
            if (CheckVsftpdConfigAnonymous(resolved)) {
                ++detected;
                MatchFinding f;
                f.filePath    = displayPath;
                f.fileName    = fileName;
                f.offset      = curOffset;
                f.lineNumber  = lineNo;
                f.identifier  = daemonPattern;
                f.matchedData = line.size() > 512 ? (line.substr(0, 512) + "...") : line;
                f.configFile  = cfg;
                findingsOut.push_back(std::move(f));
                break;
            }
        }
    }

    return detected;
}

std::string LineParseModule::RenderExport(const std::string& exportTpl, const MatchFinding& f) {
    if (exportTpl.empty()) {
        return f.filePath + " (line " + std::to_string(f.lineNumber) + "): " + f.matchedData;
    }
    std::string out = exportTpl;
    ReplaceAll(out, "[PATH]", f.filePath);
    ReplaceAll(out, "[PAHT]", f.filePath); // Compat with typo present in legacy rules
    ReplaceAll(out, "[FILENAME]", f.fileName);
    ReplaceAll(out, "[OFFSET]", std::to_string(f.offset));
    ReplaceAll(out, "[LINEOFFSET]", std::to_string(f.lineNumber));
    ReplaceAll(out, "[IDENTIFIER]", f.identifier);
    ReplaceAll(out, "[DATA]", f.matchedData);
    ReplaceAll(out, "[CONFIGFILE]", f.configFile.empty() ? "*No ConfigFile*" : f.configFile);
    return out;
}

} // namespace sdk
