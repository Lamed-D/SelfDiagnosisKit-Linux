#include "Engine/UtmpModule.h"

#include <arpa/inet.h>

#include <cstring>
#include <filesystem>
#include <fstream>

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

std::string FixedCString(const uint8_t* ptr, size_t maxLen) {
    size_t len = 0;
    while (len < maxLen && ptr[len] != 0) ++len;
    return std::string(reinterpret_cast<const char*>(ptr), len);
}

int16_t ReadLe16(const uint8_t* p) {
    uint16_t v = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
    return static_cast<int16_t>(v);
}

int32_t ReadLe32(const uint8_t* p) {
    uint32_t v = static_cast<uint32_t>(p[0]) |
                 (static_cast<uint32_t>(p[1]) << 8) |
                 (static_cast<uint32_t>(p[2]) << 16) |
                 (static_cast<uint32_t>(p[3]) << 24);
    return static_cast<int32_t>(v);
}

std::string UtmpTypeName(int16_t t) {
    switch (t) {
        case 0:   return "EMPTY";
        case 1:   return "RUN_LVL";
        case 2:   return "BOOT_TIME";
        case 3:   return "NEW_TIME";
        case 4:   return "OLD_TIME";
        case 5:   return "INIT_PROCESS";
        case 6:   return "LOGIN_PROCESS";
        case 7:   return "USER_PROCESS";
        case 8:   return "DEAD_PROCESS";
        case 9:   return "ACCOUNTING";
        case 10:  return "SIGNATURE";
        case 11:
        case 254: return "SHUTDOWN_TIME";
        default:  return std::to_string(t);
    }
}

std::string FormatUtmpAddress(const uint8_t* addrBytes) {
    bool isV6 = false;
    for (size_t i = 4; i < 16; ++i) {
        if (addrBytes[i] != 0) {
            isV6 = true;
            break;
        }
    }
    char buf[INET6_ADDRSTRLEN]{};
    if (!isV6) {
        if (inet_ntop(AF_INET, addrBytes, buf, sizeof(buf))) {
            return buf;
        }
        return "0.0.0.0";
    }
    if (inet_ntop(AF_INET6, addrBytes, buf, sizeof(buf))) {
        return buf;
    }
    return "::";
}

bool ParseUtmpRecord(const uint8_t* raw, uint64_t offset, UtmpRecordView& out) {
    // Standard glibc Linux struct utmp layout (384 bytes):
    //   0..1   short ut_type
    //   4..7   pid_t ut_pid
    //   8..39  char  ut_line[32]
    //  40..43  char  ut_id[4]
    //  44..75  char  ut_user[32]
    //  76..331 char  ut_host[256]
    // 332..333 short e_termination
    // 334..335 short e_exit
    // 336..339 int32 ut_session
    // 340..343 int32 tv_sec
    // 344..347 int32 tv_usec
    // 348..363 int32 ut_addr_v6[4]
    int16_t typeVal = ReadLe16(raw + 0);
    int32_t pidVal  = ReadLe32(raw + 4);
    int16_t termVal = ReadLe16(raw + 332);
    int16_t exitVal = ReadLe16(raw + 334);
    int32_t sessVal = ReadLe32(raw + 336);
    int32_t tvSec   = ReadLe32(raw + 340);

    out.type              = UtmpTypeName(typeVal);
    out.pid               = std::to_string(pidVal);
    out.terminal          = FixedCString(raw + 8, 32);
    out.id                = FixedCString(raw + 40, 4);
    out.user              = FixedCString(raw + 44, 32);
    out.host              = FixedCString(raw + 76, 256);
    out.terminationStatus = std::to_string(termVal);
    out.exitStatus        = std::to_string(exitVal);
    out.session           = std::to_string(sessVal);
    out.timeUtc           = FormatTimestampUtc(static_cast<time_t>(tvSec));
    out.address           = FormatUtmpAddress(raw + 348);
    out.recordOffset      = offset;
    return true;
}

const std::string* GetUtmpField(const UtmpRecordView& rec, const std::string& field) {
    std::string f = ToLower(field);
    if (f == "type") return &rec.type;
    if (f == "pid") return &rec.pid;
    if (f == "terminal") return &rec.terminal;
    if (f == "id") return &rec.id;
    if (f == "user") return &rec.user;
    if (f == "host") return &rec.host;
    if (f == "termination_status") return &rec.terminationStatus;
    if (f == "exit_status") return &rec.exitStatus;
    if (f == "session") return &rec.session;
    if (f == "time") return &rec.timeUtc;
    if (f == "address") return &rec.address;
    return nullptr;
}

} // namespace

int64_t UtmpModule::Count(const std::string& filePath,
                          const std::string& displayPath,
                          const std::vector<std::string>& conditions,
                          const std::string& exportTpl,
                          std::vector<MatchFinding>& findingsOut) {
    if (conditions.empty()) return 0;

    std::ifstream ifs(filePath, std::ios::binary);
    if (!ifs) return 0;

    struct ParsedCond {
        std::string field;
        std::string pattern;
    };
    std::vector<ParsedCond> parsed;
    for (const auto& c : conditions) {
        auto colon = c.find(':');
        if (colon == std::string::npos) continue;
        std::string field = Trim(c.substr(0, colon));
        std::string pat   = c.substr(colon + 1);
        // Support manual's "SHOUTDOWN_TIME" alias for "SHUTDOWN_TIME"
        if (ToLower(field) == "type" && pat == "SHOUTDOWN_TIME") {
            pat = "SHUTDOWN_TIME";
        }
        parsed.push_back({field, pat});
    }
    if (parsed.empty()) return 0;

    std::string fileName = fs::path(filePath).filename().string();
    uint8_t buf[kLinuxUtmpRecordSize]{};
    uint64_t offset = 0;
    int64_t matchCount = 0;

    while (ifs.read(reinterpret_cast<char*>(buf), sizeof(buf))) {
        UtmpRecordView rec;
        ParseUtmpRecord(buf, offset, rec);
        offset += sizeof(buf);

        bool allMatch = true;
        for (const auto& cond : parsed) {
            const std::string* val = GetUtmpField(rec, cond.field);
            if (!val || !MatchPattern(*val, cond.pattern)) {
                allMatch = false;
                break;
            }
        }

        if (allMatch) {
            ++matchCount;
            if (findingsOut.size() < 200) {
                MatchFinding f;
                f.filePath       = displayPath;
                f.fileName       = fileName;
                f.offset         = rec.recordOffset;
                f.lineNumber     = rec.recordOffset / kLinuxUtmpRecordSize + 1;
                f.identifier     = "utmp.count";
                f.matchedData    = rec.type + " user=" + rec.user + " host=" + rec.host + " addr=" + rec.address + " time=" + rec.timeUtc;
                f.renderedExport = RenderExport(exportTpl, rec, displayPath, fileName);
                findingsOut.push_back(std::move(f));
            }
        }
    }

    return matchCount;
}

std::string UtmpModule::RenderExport(const std::string& exportTpl,
                                     const UtmpRecordView& rec,
                                     const std::string& displayPath,
                                     const std::string& fileName) {
    if (exportTpl.empty()) {
        return rec.type + " | user=" + rec.user + " | host=" + rec.host + " | " + rec.address + " | " + rec.timeUtc;
    }
    std::string out = exportTpl;
    ReplaceAll(out, "[type]", rec.type);
    ReplaceAll(out, "[pid]", rec.pid);
    ReplaceAll(out, "[terminal]", rec.terminal);
    ReplaceAll(out, "[id]", rec.id);
    ReplaceAll(out, "[user]", rec.user);
    ReplaceAll(out, "[host]", rec.host);
    ReplaceAll(out, "[termination_status]", rec.terminationStatus);
    ReplaceAll(out, "[exit_status]", rec.exitStatus);
    ReplaceAll(out, "[session]", rec.session);
    ReplaceAll(out, "[time]", rec.timeUtc);
    ReplaceAll(out, "[address]", rec.address);
    ReplaceAll(out, "[PATH]", displayPath);
    ReplaceAll(out, "[FILENAME]", fileName);
    return out;
}

} // namespace sdk
