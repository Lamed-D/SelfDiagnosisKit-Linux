#pragma once

#include "Collector/ConfigParser.h"
#include "Core/Types.h"

#include <functional>
#include <string>
#include <vector>

namespace sdk {

struct CollectOptions {
    std::string workDir = ".";
    std::string configDir;      // empty -> auto-resolve from distro or builtin fallback
    std::string collectDir;     // defaults to <workDir>/CollectFile
    std::string outputDir = ".";
    std::string password;       // empty -> unencrypted .tar.gz
    std::string distroOverride;
    bool allowBuiltinFallback = true;
    bool createArchive = true;
    uint64_t minFreeBytes = 100ULL * 1024 * 1024; // 100 MB safety margin
    int commandTimeoutSec = 30;
    uint64_t maxSingleFileCopyBytes = 50ULL * 1024 * 1024; // 50 MB per copied file
};

struct CollectResult {
    ExitCode exitCode = ExitCode::Ok;
    std::string errorMessage;
    SystemProfile system;
    std::string collectDir;
    std::string archivePath;
    std::string logPath;
    std::string fileTreePath;
    std::string hashPath;
    std::string integrityJsonPath;
    std::string outputPrefix;
    size_t itemsExecuted = 0;
    size_t filesCollected = 0;
};

using ProgressCallback = std::function<void(int percent, const std::string& status)>;

class LinuxCollector {
public:
    CollectResult Run(const CollectOptions& opts, ProgressCallback progressCb = nullptr);

private:
    bool ExecuteShellToFile(const std::string& command, const std::string& outFile,
                            int timeoutSec, const std::string& cwd, std::ostream& log);
    void CopyPattern(const std::string& pattern, const std::string& nonVolatileRoot,
                     uint64_t maxFileBytes, std::ostream& log, size_t& copiedCount);
    void CopySingleFileSafe(const std::string& srcPath, const std::string& nonVolatileRoot,
                            uint64_t maxFileBytes, std::ostream& log, size_t& copiedCount);

    void RunSpecialCollector(const std::string& fnName,
                             const std::string& volatileDir,
                             const std::string& nonVolatileDir,
                             const CollectOptions& opts,
                             std::ostream& log,
                             size_t& copiedCount);

    void CollectNativeSecurityExtras(const std::string& volatileDir,
                                     const std::string& nonVolatileDir,
                                     std::ostream& log,
                                     size_t& copiedCount);

    bool GenerateManifestAndHashes(const std::string& collectDir,
                                   const std::string& fileTreePath,
                                   const std::string& hashPath,
                                   const std::string& integrityJsonPath,
                                   size_t& totalFiles);
};

} // namespace sdk
