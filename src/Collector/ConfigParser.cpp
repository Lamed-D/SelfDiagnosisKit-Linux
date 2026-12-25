#include "Collector/ConfigParser.h"
#include "Core/Types.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>

namespace sdk {

namespace fs = std::filesystem;

namespace {

std::string UnescapeConfigCommand(const std::string& raw) {
    // Rules from dist_selfdiag config header:
    //   "\\;" -> "\;" (escaped backslash + semicolon for find -exec ... \;)
    //   "\|"  -> "|"
    //   "\;"  -> ";"
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 3 < raw.size() && raw[i + 1] == '\\' && raw[i + 2] == '\\' && raw[i + 3] == ';') {
            out += "\\;";
            i += 3;
        } else if (raw[i] == '\\' && i + 2 < raw.size() && raw[i + 1] == '\\' && raw[i + 2] == ';') {
            out += "\\;";
            i += 2;
        } else if (raw[i] == '\\' && i + 1 < raw.size() && (raw[i + 1] == '|' || raw[i + 1] == ';')) {
            out.push_back(raw[i + 1]);
            ++i;
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

bool LooksLikeDumpFilename(const std::string& token) {
    std::string t = Trim(token);
    if (t.empty()) return false;
    if (t.find('/') != std::string::npos || t.find(' ') != std::string::npos) return false;
    for (unsigned char c : t) {
        if (!std::isalnum(c) && c != '_' && c != '-' && c != '.') return false;
    }
    return true;
}

// Find last comma outside single/double quotes and parentheses
size_t FindTopLevelLastComma(const std::string& s) {
    bool inSingle = false;
    bool inDouble = false;
    int parenDepth = 0;
    size_t lastComma = std::string::npos;

    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (c == '\\' && !inSingle && i + 1 < s.size()) {
            ++i;
            continue;
        }
        if (c == '\'' && !inDouble) {
            inSingle = !inSingle;
        } else if (c == '"' && !inSingle) {
            inDouble = !inDouble;
        } else if (!inSingle && !inDouble) {
            if (c == '(') ++parenDepth;
            else if (c == ')' && parenDepth > 0) --parenDepth;
            else if (c == ',' && parenDepth == 0) lastComma = i;
        }
    }
    return lastComma;
}

} // namespace

const std::vector<std::string>& StandardConfigFileOrder() {
    static const std::vector<std::string> kOrder = {
        "system",
        "process",
        "network",
        "login",
        "storage",
        "package",
        "user",
        "autorun",
        "binary",
        "browser",
        "etclog",
        "weblog",
        "addition",
    };
    return kOrder;
}

std::string ResolveDistroConfigDir(const std::string& distroId, const std::string& baseDir) {
    std::error_code ec;
    const std::vector<fs::path> candidates = {
        fs::path(baseDir) / distroId,
        fs::path(baseDir) / "configs" / distroId,
        fs::path(".") / distroId,
        fs::path(".") / "configs" / distroId,
        fs::path("/etc/selfdiag") / distroId,
    };
    for (const auto& p : candidates) {
        if (fs::is_directory(p, ec)) {
            return p.string();
        }
    }
    return {};
}

bool ParseConfigFile(const std::string& filePath, const std::string& category,
                     std::vector<CollectItem>& outItems, std::string& errMsg) {
    std::ifstream ifs(filePath);
    if (!ifs) {
        errMsg = "Cannot open config file: " + filePath;
        return false;
    }

    std::string line;
    while (std::getline(ifs, line)) {
        std::string trimmed = Trim(line);
        if (trimmed.empty() || trimmed[0] == '#') continue;

        auto firstComma = trimmed.find(',');
        if (firstComma == std::string::npos) continue;

        std::string enableStr = Trim(trimmed.substr(0, firstComma));
        std::string rest = Trim(trimmed.substr(firstComma + 1));
        if (rest.empty()) continue;

        CollectItem item;
        item.category = category;
        item.enabled  = (enableStr == "true");

        // Special internal collector keyword: _process_, _binfiles_, _apache_, etc.
        if (rest.size() >= 3 && rest.front() == '_' && rest.back() == '_' &&
            rest.find(',') == std::string::npos && rest.find(' ') == std::string::npos) {
            item.kind = CollectItemKind::SpecialFunc;
            item.commandOrPath = rest;
            outItems.push_back(std::move(item));
            continue;
        }

        // Distinguish `enable,command,dumped_file` vs `enable,/path/to/copy`
        size_t lastComma = FindTopLevelLastComma(rest);
        if (lastComma != std::string::npos) {
            std::string possibleOut = Trim(rest.substr(lastComma + 1));
            std::string possibleCmd = Trim(rest.substr(0, lastComma));
            if (LooksLikeDumpFilename(possibleOut) && !possibleCmd.empty()) {
                item.kind = CollectItemKind::Command;
                item.commandOrPath = UnescapeConfigCommand(possibleCmd);
                item.outputFile = possibleOut;
                outItems.push_back(std::move(item));
                continue;
            }
        }

        // Copy file/directory/glob entry
        item.kind = CollectItemKind::CopyPath;
        item.commandOrPath = rest;
        outItems.push_back(std::move(item));
    }

    return true;
}

bool LoadDistroConfigs(const std::string& configDir, std::vector<CollectItem>& outItems,
                       std::string& errMsg) {
    outItems.clear();
    std::error_code ec;
    if (!fs::is_directory(configDir, ec)) {
        errMsg = "Configuration directory not found: " + configDir;
        return false;
    }

    int loadedFiles = 0;
    for (const auto& cat : StandardConfigFileOrder()) {
        fs::path fp = fs::path(configDir) / (cat + ".txt");
        if (!fs::exists(fp, ec)) {
            errMsg = "Missing required config file: " + fp.string();
            return false;
        }
        if (!ParseConfigFile(fp.string(), cat, outItems, errMsg)) {
            return false;
        }
        ++loadedFiles;
    }

    return loadedFiles > 0;
}

std::vector<CollectItem> BuildBuiltinFallbackProfile(const std::string& distroId) {
    std::vector<CollectItem> items;
    auto addCmd = [&](const char* cat, const char* cmd, const char* out) {
        items.push_back({cat, true, CollectItemKind::Command, cmd, out});
    };
    auto addCopy = [&](const char* cat, const char* path) {
        items.push_back({cat, true, CollectItemKind::CopyPath, path, ""});
    };
    auto addSpecial = [&](const char* cat, const char* fn) {
        items.push_back({cat, true, CollectItemKind::SpecialFunc, fn, ""});
    };

    // System
    addCmd("system", "date", "date_dmp");
    addCmd("system", "timedatectl", "timezone_dmp");
    addCmd("system", "uptime", "uptime_dmp");
    addCmd("system", "uname -a", "uname_dmp");
    addCopy("system", "/etc/*release");
    addCmd("system", "dmesg", "dmesg_dmp");
    addCmd("system", "lscpu", "lscpu_dmp");
    if (distroId == "ubuntu" || distroId == "kali") {
        addCmd("system", "apparmor_status", "apparmor_dmp");
    } else {
        addCmd("system", "sestatus", "selinux_dmp");
    }

    // Process
    addSpecial("process", "_process_");
    addCmd("process", "vmstat", "vmstat_dmp");
    addCmd("process", "lsmod", "module_dmp");
    addCmd("process", "lsof -w", "openedfile_dmp");
    addCmd("process", "systemctl list-unit-files", "service_dmp");
    addCmd("process", "ls -al /proc/[0-9]*/exe 2>/dev/null", "proclist_dmp");

    // Network
    addCmd("network", "ip a", "ip_dmp");
    addCmd("network", "ss -anp", "session_dmp");
    addCmd("network", "ip n show", "arp_dmp");
    addCmd("network", "ip r", "route_dmp");
    addCmd("network", "lsof -i -P -n", "openedsocket_dmp");
    addCmd("network", "ss -0bp", "bpflist_dmp");
    addCopy("network", "/etc/hosts");
    addCopy("network", "/etc/hosts.allow");
    addCopy("network", "/etc/hosts.deny");

    // Login & User
    addCmd("login", "whoami", "whoami_dmp");
    addCmd("login", "w", "w_dmp");
    addCmd("login", "who -a", "who_dmp");
    addCmd("login", "last", "last_dmp");
    addCmd("login", "lastb", "lastb_dmp");
    addCmd("login", "lastlog", "lastlog_dmp");
    addCopy("user", "/etc/passwd");
    addCopy("user", "/etc/group");
    addCopy("user", "/root/.bash_history");
    addCopy("user", "/home/*/.bash_history");
    addCopy("user", "/root/.zsh_history");
    addCopy("user", "/home/*/.zsh_history");

    // Autorun & Storage & Package
    addCopy("autorun", "/etc/crontab");
    addCopy("autorun", "/etc/cron.d");
    addCopy("autorun", "/var/spool/cron");
    addCmd("storage", "df -h", "df_dmp");
    addCopy("storage", "/etc/fstab");
    if (distroId == "ubuntu" || distroId == "kali") {
        addCmd("package", "dpkg -l", "dpkg_dmp");
    } else {
        addSpecial("package", "_yum_");
    }

    // Binary & Logs
    addSpecial("binary", "_binfiles_");
    addCopy("etclog", "/var/log/auth.log");
    addCopy("etclog", "/var/log/secure");
    addCopy("etclog", "/var/log/syslog");
    addCopy("etclog", "/var/log/messages");
    addCopy("etclog", "/var/run/utmp");
    addCopy("etclog", "/run/utmp");
    addCopy("etclog", "/var/log/wtmp");
    addCopy("etclog", "/var/log/btmp");

    return items;
}

} // namespace sdk
