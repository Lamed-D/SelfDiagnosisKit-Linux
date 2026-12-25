#include "Core/OsDetect.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pwd.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <cstdlib>
#include <fstream>
#include <map>
#include <sstream>

namespace sdk {

namespace {

std::string ReadFirstLine(const std::string& path) {
    std::ifstream ifs(path);
    std::string line;
    if (ifs && std::getline(ifs, line)) {
        return Trim(line);
    }
    return {};
}

std::string StripQuotes(std::string s) {
    s = Trim(s);
    if (s.size() >= 2 &&
        ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\''))) {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

std::string NormalizeDistroId(const std::string& rawId, const std::string& pretty) {
    std::string id = ToLower(rawId);
    std::string p  = ToLower(pretty);

    if (id == "ubuntu" || p.find("ubuntu") != std::string::npos) return "ubuntu";
    if (id == "kali"   || p.find("kali") != std::string::npos)   return "kali";
    if (id == "centos" || p.find("centos") != std::string::npos) return "centos";
    if (id == "rhel" || id == "redhat" || p.find("red hat") != std::string::npos) return "redhat";
    if (id == "rocky"  || p.find("rocky") != std::string::npos)  return "rocky";
    if (id == "amzn" || id == "amazon" || p.find("amazon linux") != std::string::npos) return "amazon";
    if (id == "ol" || id == "oracle" || p.find("oracle") != std::string::npos) return "oracle";
    // Compatible fallbacks for Debian/Alma/Fedora/Alpine
    if (id == "debian" || p.find("debian") != std::string::npos) return "ubuntu";
    if (id == "almalinux" || id == "fedora") return "rocky";
    return "ubuntu";
}

std::string DetectPrimaryIpAddress() {
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) != 0 || !ifaddr) return "127.0.0.1";

    std::string bestIp = "127.0.0.1";
    for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if ((ifa->ifa_flags & IFF_LOOPBACK) != 0) continue;
        if ((ifa->ifa_flags & IFF_UP) == 0) continue;

        char buf[INET_ADDRSTRLEN]{};
        auto* sin = reinterpret_cast<struct sockaddr_in*>(ifa->ifa_addr);
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
            bestIp = buf;
            break;
        }
    }
    freeifaddrs(ifaddr);
    return bestIp;
}

std::string DetectTimezone() {
    std::string tz = ReadFirstLine("/etc/timezone");
    if (!tz.empty()) return tz;

    char linkBuf[256]{};
    ssize_t n = readlink("/etc/localtime", linkBuf, sizeof(linkBuf) - 1);
    if (n > 0) {
        linkBuf[n] = '\0';
        std::string target(linkBuf);
        auto pos = target.find("zoneinfo/");
        if (pos != std::string::npos) {
            return target.substr(pos + 9);
        }
    }
    std::time_t now = std::time(nullptr);
    std::tm tmBuf{};
    localtime_r(&now, &tmBuf);
    char zbuf[32]{};
    std::strftime(zbuf, sizeof(zbuf), "%Z (%z)", &tmBuf);
    return zbuf;
}

} // namespace

std::vector<AccountInfo> LoadAccountsFromPasswd(const std::string& passwdPath,
                                                const std::string& groupPath) {
    std::map<uint32_t, std::string> gidMap;
    if (!groupPath.empty()) {
        std::ifstream gfs(groupPath);
        std::string line;
        while (std::getline(gfs, line)) {
            auto parts = SplitString(line, ':');
            if (parts.size() >= 3) {
                try {
                    uint32_t gid = static_cast<uint32_t>(std::stoul(parts[2]));
                    gidMap[gid] = parts[0];
                } catch (...) {}
            }
        }
    }

    std::vector<AccountInfo> out;
    std::ifstream ifs(passwdPath);
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.empty() || line[0] == '#') continue;
        auto parts = SplitString(line, ':');
        if (parts.size() < 7) continue;

        AccountInfo acc;
        acc.username = parts[0];
        try {
            acc.uid = static_cast<uint32_t>(std::stoul(parts[2]));
            acc.gid = static_cast<uint32_t>(std::stoul(parts[3]));
        } catch (...) {}
        auto it = gidMap.find(acc.gid);
        acc.groupName = (it != gidMap.end()) ? it->second : std::to_string(acc.gid);
        acc.homeDir = parts[5];
        acc.shell   = parts[6];

        // Include root, standard interactive users (uid >= 1000 or login shell)
        bool interactiveShell = (acc.shell.find("nologin") == std::string::npos &&
                                 acc.shell.find("/false") == std::string::npos &&
                                 !acc.shell.empty());
        if (acc.uid == 0 || acc.uid >= 1000 || interactiveShell) {
            out.push_back(std::move(acc));
        }
    }
    return out;
}

bool CheckKernelSupported(std::string& kernelVersionOut) {
    struct utsname uts{};
    if (uname(&uts) != 0) return true;
    kernelVersionOut = uts.release;
    int major = 0, minor = 0, patch = 0;
    if (std::sscanf(uts.release, "%d.%d.%d", &major, &minor, &patch) >= 2) {
        if (major < 2) return false;
        if (major == 2 && minor < 6) return false;
        if (major == 2 && minor == 6 && patch < 32) return false;
    }
    return true;
}

SystemProfile DetectSystemProfile(const std::string& distroOverride) {
    SystemProfile prof;

    struct utsname uts{};
    if (uname(&uts) == 0) {
        prof.kernelRelease = uts.release;
        prof.arch = uts.machine;
        prof.hostname = uts.nodename;
    }

    if (prof.hostname.empty()) {
        char hbuf[256]{};
        if (gethostname(hbuf, sizeof(hbuf) - 1) == 0) {
            prof.hostname = hbuf;
        } else {
            prof.hostname = "unknown-host";
        }
    }

    std::string rawId;
    std::string pretty;
    {
        std::ifstream ifs("/etc/os-release");
        std::string line;
        while (std::getline(ifs, line)) {
            if (line.rfind("ID=", 0) == 0) {
                rawId = StripQuotes(line.substr(3));
            } else if (line.rfind("PRETTY_NAME=", 0) == 0) {
                pretty = StripQuotes(line.substr(12));
            }
        }
    }
    if (pretty.empty()) {
        pretty = ReadFirstLine("/etc/redhat-release");
    }
    if (pretty.empty()) {
        pretty = ReadFirstLine("/etc/system-release");
    }
    if (pretty.empty()) {
        pretty = "Linux " + prof.kernelRelease;
    }

    prof.osPrettyName = pretty;
    prof.distroId = !distroOverride.empty()
                        ? ToLower(distroOverride)
                        : NormalizeDistroId(rawId, pretty);
    prof.ipAddress = DetectPrimaryIpAddress();
    prof.timezone  = DetectTimezone();

    const char* envUser = std::getenv("SUDO_USER");
    if (!envUser || !*envUser) envUser = std::getenv("USER");
    if (envUser && *envUser) {
        prof.loginAccount = envUser;
    } else if (struct passwd* pw = getpwuid(geteuid())) {
        prof.loginAccount = pw->pw_name;
    } else {
        prof.loginAccount = "root";
    }

    prof.collectTime  = FormatTimestampNow();
    prof.analysisTime = prof.collectTime;
    prof.accounts     = LoadAccountsFromPasswd("/etc/passwd", "/etc/group");
    return prof;
}

} // namespace sdk
