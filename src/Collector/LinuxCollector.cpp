#include "Collector/LinuxCollector.h"
#include "Core/ArchiveUtil.h"
#include "Core/CryptoUtil.h"
#include "Core/OsDetect.h"

#include <fcntl.h>
#include <glob.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>

namespace sdk {

namespace fs = std::filesystem;

namespace {

std::string SanitizeFilenameToken(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '.' || c == '-' || c == '_') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('_');
        }
    }
    return out.empty() ? "unknown" : out;
}

bool IsRegularReadable(const std::string& path, struct stat& stOut) {
    if (lstat(path.c_str(), &stOut) != 0) return false;
    return S_ISREG(stOut.st_mode);
}

void CopyDedupProcExecutables(const std::string& nonVolatileDir, std::ostream& log, size_t& copiedCount) {
    std::set<std::pair<dev_t, ino_t>> seen;
    std::error_code ec;
    if (!fs::is_directory("/proc", ec)) return;

    for (const auto& entry : fs::directory_iterator("/proc", fs::directory_options::skip_permission_denied, ec)) {
        std::string pidStr = entry.path().filename().string();
        if (pidStr.empty() || !std::all_of(pidStr.begin(), pidStr.end(),
                                           [](unsigned char c) { return std::isdigit(c) != 0; })) {
            continue;
        }
        std::string exePath = "/proc/" + pidStr + "/exe";
        struct stat st{};
        if (stat(exePath.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) continue;
        if (st.st_size <= 0 || st.st_size > 100 * 1024 * 1024) continue;

        auto key = std::make_pair(st.st_dev, st.st_ino);
        if (!seen.insert(key).second) continue;

        fs::path dst = fs::path(nonVolatileDir) / "proc" / pidStr / "exe";
        fs::create_directories(dst.parent_path(), ec);
        std::ifstream ifs(exePath, std::ios::binary);
        std::ofstream ofs(dst, std::ios::binary);
        if (ifs && ofs) {
            ofs << ifs.rdbuf();
            ++copiedCount;
        }
    }
    log << "[NATIVE] Deduplicated /proc/<pid>/exe copy complete (" << seen.size() << " unique binaries)\n";
}

} // namespace

bool LinuxCollector::ExecuteShellToFile(const std::string& command, const std::string& outFile,
                                        int timeoutSec, const std::string& cwd, std::ostream& log) {
    pid_t pid = fork();
    if (pid < 0) {
        log << "[ERROR] fork() failed for command: " << command << "\n";
        return false;
    }

    if (pid == 0) {
        // Child process: create own process group so timeout can clean up pipelines cleanly
        setpgid(0, 0);
        if (!cwd.empty()) {
            if (chdir(cwd.c_str()) != 0) {
                // Keep inherited working directory
            }
        }
        int fd = open(outFile.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0640);
        if (fd >= 0) {
            dup2(fd, STDOUT_FILENO);
            close(fd);
        }
        int devNull = open("/dev/null", O_WRONLY);
        if (devNull >= 0) {
            dup2(devNull, STDERR_FILENO);
            close(devNull);
        }
        execl("/bin/bash", "bash", "-c", command.c_str(), static_cast<char*>(nullptr));
        execl("/bin/sh", "sh", "-c", command.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }

    // Parent: poll with timeout
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeoutSec);
    int status = 0;
    while (true) {
        pid_t rc = waitpid(pid, &status, WNOHANG);
        if (rc == pid) {
            return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
        if (rc < 0) return false;
        if (std::chrono::steady_clock::now() >= deadline) {
            kill(-pid, SIGTERM);
            usleep(200000);
            kill(-pid, SIGKILL);
            waitpid(pid, &status, 0);
            log << "[WARN] Command timed out (" << timeoutSec << "s): " << command << "\n";
            return false;
        }
        usleep(50000);
    }
}

void LinuxCollector::CopySingleFileSafe(const std::string& srcPath, const std::string& nonVolatileRoot,
                                        uint64_t maxFileBytes, std::ostream& log, size_t& copiedCount) {
    struct stat st{};
    if (!IsRegularReadable(srcPath, st)) return;
    if (static_cast<uint64_t>(st.st_size) > maxFileBytes) {
        log << "[SKIP] File exceeds size limit (" << st.st_size << " B): " << srcPath << "\n";
        return;
    }

    std::string rel = srcPath;
    while (!rel.empty() && rel.front() == '/') rel.erase(rel.begin());
    if (rel.empty()) return;

    fs::path dst = fs::path(nonVolatileRoot) / rel;
    std::error_code ec;
    fs::create_directories(dst.parent_path(), ec);
    if (ec) return;

    std::ifstream ifs(srcPath, std::ios::binary);
    if (!ifs) return;
    std::ofstream ofs(dst, std::ios::binary);
    if (!ofs) return;

    ofs << ifs.rdbuf();
    if (ofs.good()) {
        ++copiedCount;
    }
}

void LinuxCollector::CopyPattern(const std::string& pattern, const std::string& nonVolatileRoot,
                                 uint64_t maxFileBytes, std::ostream& log, size_t& copiedCount) {
    glob_t g{};
    int flags = GLOB_TILDE;
    int rc = glob(pattern.c_str(), flags, nullptr, &g);
    if (rc != 0) {
        globfree(&g);
        return;
    }

    std::error_code ec;
    for (size_t i = 0; i < g.gl_pathc; ++i) {
        std::string matched = g.gl_pathv[i];
        struct stat st{};
        if (lstat(matched.c_str(), &st) != 0) continue;

        if (S_ISREG(st.st_mode)) {
            CopySingleFileSafe(matched, nonVolatileRoot, maxFileBytes, log, copiedCount);
        } else if (S_ISDIR(st.st_mode)) {
            for (auto it = fs::recursive_directory_iterator(
                     matched, fs::directory_options::skip_permission_denied, ec);
                 !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
                struct stat cst{};
                if (lstat(it->path().c_str(), &cst) == 0 && S_ISREG(cst.st_mode)) {
                    CopySingleFileSafe(it->path().string(), nonVolatileRoot, maxFileBytes, log, copiedCount);
                }
            }
            ec.clear();
        }
    }
    globfree(&g);
}

void LinuxCollector::RunSpecialCollector(const std::string& fnName,
                                         const std::string& volatileDir,
                                         const std::string& nonVolatileDir,
                                         const CollectOptions& opts,
                                         std::ostream& log,
                                         size_t& copiedCount) {
    log << "[SPECIAL] Running " << fnName << "\n";

    if (fnName == "_process_") {
        ExecuteShellToFile("ps -auxww", volatileDir + "/ps_dmp", opts.commandTimeoutSec, opts.workDir, log);
        ExecuteShellToFile("ps -efH", volatileDir + "/pstree_dmp", opts.commandTimeoutSec, opts.workDir, log);
        // Capture processes executing deleted binaries or running from /dev/shm or /tmp
        ExecuteShellToFile(
            "for p in /proc/[0-9]*; do "
            "  pid=${p#/proc/}; "
            "  exe=$(readlink \"$p/exe\" 2>/dev/null); "
            "  cmd=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null); "
            "  [ -n \"$exe\" ] && printf 'PID=%s EXE=%s CMD=%s\\n' \"$pid\" \"$exe\" \"$cmd\"; "
            "done",
            volatileDir + "/proc_detail_dmp", opts.commandTimeoutSec, opts.workDir, log);
    } else if (fnName == "_binfiles_") {
        ExecuteShellToFile(
            "find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin "
            "-maxdepth 2 -type f -ls 2>/dev/null",
            volatileDir + "/binfiles_dmp", opts.commandTimeoutSec, opts.workDir, log);
        ExecuteShellToFile(
            "find / -xdev \\( -perm -4000 -o -perm -2000 \\) -type f -ls 2>/dev/null",
            volatileDir + "/suid_sgid_dmp", opts.commandTimeoutSec, opts.workDir, log);
    } else if (fnName == "_yum_") {
        ExecuteShellToFile("rpm -qa --qf '%{INSTALLTIME:date} | %{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\\n' 2>/dev/null | sort",
                           volatileDir + "/yum_dmp", opts.commandTimeoutSec, opts.workDir, log);
    } else if (fnName == "_apache_") {
        CopyPattern("/var/log/apache2/*", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/var/log/httpd/*", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
    } else if (fnName == "_apache_doc_") {
        CopyPattern("/etc/apache2/apache2.conf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/etc/apache2/sites-enabled/*", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/etc/httpd/conf/httpd.conf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/etc/httpd/conf.d/*.conf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
    } else if (fnName == "_nginx_") {
        CopyPattern("/var/log/nginx/*", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
    } else if (fnName == "_nginx_doc_") {
        CopyPattern("/etc/nginx/nginx.conf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/etc/nginx/conf.d/*.conf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/etc/nginx/sites-enabled/*", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
    } else if (fnName == "_tomcat_") {
        CopyPattern("/var/log/tomcat*/*", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/opt/tomcat*/conf/server.xml", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
    } else if (fnName == "_mariadb_") {
        CopyPattern("/etc/my.cnf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/etc/my.cnf.d/*.cnf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/etc/mysql/mariadb.conf.d/*.cnf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/var/log/mariadb/*", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
    } else if (fnName == "_mysqldb_") {
        CopyPattern("/etc/mysql/my.cnf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/etc/mysql/mysql.conf.d/*.cnf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/var/log/mysql/*", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
    } else if (fnName == "_postgresqldb_") {
        CopyPattern("/etc/postgresql/*/*/postgresql.conf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/etc/postgresql/*/*/pg_hba.conf", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
        CopyPattern("/var/log/postgresql/*", nonVolatileDir, opts.maxSingleFileCopyBytes, log, copiedCount);
    } else {
        log << "[WARN] Unknown special collector skipped: " << fnName << "\n";
    }
}

void LinuxCollector::CollectNativeSecurityExtras(const std::string& volatileDir,
                                                 const std::string& nonVolatileDir,
                                                 std::ostream& log,
                                                 size_t& copiedCount) {
    // 1. LD_PRELOAD / dynamic linker persistence checks
    CopySingleFileSafe("/etc/ld.so.preload", nonVolatileDir, 1024 * 1024, log, copiedCount);
    CopyPattern("/etc/ld.so.conf.d/*.conf", nonVolatileDir, 1024 * 1024, log, copiedCount);

    // 2. SSH authorized_keys & sshd_config persistence
    CopySingleFileSafe("/etc/ssh/sshd_config", nonVolatileDir, 1024 * 1024, log, copiedCount);
    CopyPattern("/etc/ssh/sshd_config.d/*.conf", nonVolatileDir, 1024 * 1024, log, copiedCount);
    CopySingleFileSafe("/root/.ssh/authorized_keys", nonVolatileDir, 1024 * 1024, log, copiedCount);
    CopyPattern("/home/*/.ssh/authorized_keys", nonVolatileDir, 1024 * 1024, log, copiedCount);

    // 3. Container / virtualization context
    {
        std::ofstream ofs(volatileDir + "/container_dmp");
        if (ofs) {
            std::error_code ec;
            ofs << "dockerenv=" << (fs::exists("/.dockerenv", ec) ? "yes" : "no") << "\n";
            ofs << "containerenv=" << (fs::exists("/run/.containerenv", ec) ? "yes" : "no") << "\n";
            std::ifstream cg("/proc/1/cgroup");
            if (cg) {
                ofs << "--- /proc/1/cgroup ---\n" << cg.rdbuf() << "\n";
            }
        }
    }

    // 4. Recent journalctl auth/system snapshot (helps on modern systemd servers without rsyslog)
    ExecuteShellToFile("command -v journalctl >/dev/null 2>&1 && journalctl -n 5000 --no-pager --output=short-iso",
                       volatileDir + "/journal_dmp", 15, ".", log);

    // 5. Deduplicated /proc/<pid>/exe snapshot if not already collected by script/copy_exe.sh
    std::error_code ec;
    if (!fs::is_directory(fs::path(nonVolatileDir) / "proc", ec)) {
        CopyDedupProcExecutables(nonVolatileDir, log, copiedCount);
    }
}

bool LinuxCollector::GenerateManifestAndHashes(const std::string& collectDir,
                                               const std::string& fileTreePath,
                                               const std::string& hashPath,
                                               const std::string& integrityJsonPath,
                                               size_t& totalFiles) {
    totalFiles = 0;
    std::ofstream treeOut(fileTreePath);
    std::ofstream hashOut(hashPath);
    std::ofstream jsonOut(integrityJsonPath);
    if (!treeOut || !hashOut || !jsonOut) return false;

    std::vector<fs::path> files;
    std::error_code ec;
    for (auto it = fs::recursive_directory_iterator(
             collectDir, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (it->is_regular_file(ec)) {
            files.push_back(it->path());
        }
    }
    std::sort(files.begin(), files.end());

    hashOut << "# SHA256  SHA1  MD5  SIZE  PATH\n";
    jsonOut << "{\n  \"generated_at\": \"" << EscapeJson(FormatTimestampNow()) << "\",\n"
            << "  \"files\": [\n";

    bool firstJson = true;
    for (const auto& fp : files) {
        fs::path rel = fs::relative(fp, collectDir, ec);
        std::string relStr = rel.generic_string();
        uint64_t sz = fs::file_size(fp, ec);
        treeOut << sz << "\t" << relStr << "\n";

        FileHashes h;
        if (ComputeFileHashes(fp.string(), h)) {
            hashOut << h.sha256 << "  " << h.sha1 << "  " << h.md5 << "  " << sz << "  " << relStr << "\n";
            if (!firstJson) jsonOut << ",\n";
            firstJson = false;
            jsonOut << "    {\"path\": \"" << EscapeJson(relStr)
                    << "\", \"size\": " << sz
                    << ", \"sha256\": \"" << h.sha256
                    << "\", \"sha1\": \"" << h.sha1
                    << "\", \"md5\": \"" << h.md5 << "\"}";
        }
        ++totalFiles;
    }

    jsonOut << "\n  ]\n}\n";
    return true;
}

CollectResult LinuxCollector::Run(const CollectOptions& opts, ProgressCallback progressCb) {
    CollectResult res;
    res.system = DetectSystemProfile(opts.distroOverride);
    res.collectDir = opts.collectDir.empty()
                         ? (fs::path(opts.workDir) / "CollectFile").string()
                         : opts.collectDir;

    std::error_code ec;
    fs::create_directories(opts.outputDir, ec);

    // Disk space safety check (Manual ExitCode::InsufficientStorage = 5)
    uint64_t avail = GetAvailableDiskBytes(opts.outputDir);
    if (avail > 0 && avail < opts.minFreeBytes) {
        res.exitCode = ExitCode::InsufficientStorage;
        res.errorMessage = "Insufficient free disk space (" + std::to_string(avail / (1024 * 1024)) + " MB available)";
        return res;
    }

    // Load distro collection configuration
    std::vector<CollectItem> items;
    std::string cfgDir = opts.configDir.empty()
                             ? ResolveDistroConfigDir(res.system.distroId, opts.workDir)
                             : opts.configDir;
    if (!cfgDir.empty()) {
        std::string cfgErr;
        if (!LoadDistroConfigs(cfgDir, items, cfgErr)) {
            res.exitCode = fs::is_directory(cfgDir, ec)
                               ? ExitCode::ConfigFileNotExist
                               : ExitCode::ConfigDirNotExist;
            res.errorMessage = cfgErr;
            return res;
        }
    } else if (opts.allowBuiltinFallback) {
        items = BuildBuiltinFallbackProfile(res.system.distroId);
    } else {
        res.exitCode = ExitCode::ConfigDirNotExist;
        res.errorMessage = "Distro configuration directory not found for: " + res.system.distroId;
        return res;
    }

    // Prepare CollectFile/Volatile and CollectFile/NonVolatile
    std::string volatileDir    = (fs::path(res.collectDir) / "Volatile").string();
    std::string nonVolatileDir = (fs::path(res.collectDir) / "NonVolatile").string();
    fs::remove_all(res.collectDir, ec);
    fs::create_directories(volatileDir, ec);
    fs::create_directories(nonVolatileDir, ec);

    std::string tsCompact = FormatTimestampCompactNow();
    res.outputPrefix = SanitizeFilenameToken(res.system.distroId) + "_" +
                       SanitizeFilenameToken(res.system.hostname) + "_" +
                       SanitizeFilenameToken(res.system.ipAddress) + "_" + tsCompact;

    res.logPath           = (fs::path(opts.outputDir) / (res.outputPrefix + "_collect.log")).string();
    res.fileTreePath      = (fs::path(opts.outputDir) / (res.outputPrefix + "_filetree.txt")).string();
    res.hashPath          = (fs::path(opts.outputDir) / (res.outputPrefix + "_hash.txt")).string();
    res.integrityJsonPath = (fs::path(opts.outputDir) / (res.outputPrefix + "_integrity.json")).string();

    std::ofstream log(res.logPath);
    log << "=== SelfDiagnosisKit-Linux Collection Log ===\n";
    log << "StartTime: " << res.system.collectTime << "\n";
    log << "Distro:    " << res.system.distroId << " (" << res.system.osPrettyName << ")\n";
    log << "Kernel:    " << res.system.kernelRelease << " (" << res.system.arch << ")\n";
    log << "Host/IP:   " << res.system.hostname << " / " << res.system.ipAddress << "\n";
    log << "ConfigDir: " << (cfgDir.empty() ? "<built-in fallback>" : cfgDir) << "\n\n";

    // Filter enabled items & execute Volatile (Command/Special) first, then NonVolatile (CopyPath)
    std::vector<CollectItem> ordered;
    for (const auto& it : items) {
        if (it.enabled && it.kind != CollectItemKind::CopyPath) ordered.push_back(it);
    }
    for (const auto& it : items) {
        if (it.enabled && it.kind == CollectItemKind::CopyPath) ordered.push_back(it);
    }

    const size_t totalSteps = ordered.size() + 2; // + native extras + manifest/archive
    size_t stepIdx = 0;

    for (const auto& item : ordered) {
        int pct = static_cast<int>((stepIdx * 85) / std::max<size_t>(1, totalSteps));
        if (progressCb) {
            progressCb(pct, "[" + item.category + "] " + item.commandOrPath.substr(0, 60));
        }

        if (item.kind == CollectItemKind::Command) {
            std::string outPath = (fs::path(volatileDir) / item.outputFile).string();
            log << "[CMD:" << item.category << "] " << item.commandOrPath << " -> " << item.outputFile << "\n";
            ExecuteShellToFile(item.commandOrPath, outPath, opts.commandTimeoutSec, opts.workDir, log);
        } else if (item.kind == CollectItemKind::SpecialFunc) {
            RunSpecialCollector(item.commandOrPath, volatileDir, nonVolatileDir, opts, log, res.filesCollected);
        } else if (item.kind == CollectItemKind::CopyPath) {
            log << "[COPY:" << item.category << "] " << item.commandOrPath << "\n";
            CopyPattern(item.commandOrPath, nonVolatileDir, opts.maxSingleFileCopyBytes, log, res.filesCollected);
        }
        ++res.itemsExecuted;
        ++stepIdx;
    }

    if (progressCb) progressCb(88, "Collecting native forensic artifacts...");
    CollectNativeSecurityExtras(volatileDir, nonVolatileDir, log, res.filesCollected);

    if (progressCb) progressCb(92, "Computing SHA-256/SHA-1/MD5 integrity manifest...");
    if (!GenerateManifestAndHashes(res.collectDir, res.fileTreePath, res.hashPath,
                                   res.integrityJsonPath, res.filesCollected)) {
        res.exitCode = ExitCode::HashNotCalculated;
        res.errorMessage = "Failed to generate collection integrity hash manifest";
        return res;
    }

    if (opts.createArchive) {
        if (progressCb) progressCb(96, opts.password.empty() ? "Compressing tar.gz archive..." : "Encrypting AES-256 tar.gz archive...");
        std::string ext = opts.password.empty() ? ".tar.gz" : ".tar.gz.enc";
        res.archivePath = (fs::path(opts.outputDir) / (res.outputPrefix + ext)).string();
        std::string archErr;
        if (!CreateEncryptedTarGz(res.collectDir, res.archivePath, opts.password, archErr)) {
            res.exitCode = ExitCode::CompressionError;
            res.errorMessage = archErr;
            return res;
        }
        log << "[ARCHIVE] Created: " << res.archivePath << "\n";
    }

    log << "\nEndTime: " << FormatTimestampNow() << "\n";
    log << "TotalFiles: " << res.filesCollected << "\n";
    if (progressCb) progressCb(100, "Collection completed");

    res.exitCode = ExitCode::Ok;
    return res;
}

} // namespace sdk
