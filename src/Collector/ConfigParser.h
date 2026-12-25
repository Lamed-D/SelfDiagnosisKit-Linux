#pragma once

#include <string>
#include <vector>

namespace sdk {

enum class CollectItemKind {
    Command,     // true,<shell_command>,<output_dump_filename>
    CopyPath,    // true,<file_or_dir_or_glob>
    SpecialFunc, // true,_process_ / _binfiles_ / _apache_ / ...
};

struct CollectItem {
    std::string category; // system, process, network, login, user, autorun, package, storage, binary, browser, etclog, weblog, addition
    bool enabled = false;
    CollectItemKind kind = CollectItemKind::Command;
    std::string commandOrPath;
    std::string outputFile; // for Command -> CollectFile/Volatile/<outputFile>
};

// Standard 13 profile files in collection order (Volatile-heavy first, then NonVolatile)
const std::vector<std::string>& StandardConfigFileOrder();

// Resolve configuration directory: checks ./<distro>, ./configs/<distro>, <exeDir>/<distro>, <exeDir>/configs/<distro>
std::string ResolveDistroConfigDir(const std::string& distroId, const std::string& baseDir = ".");

// Parse a single .txt config file in dist_selfdiag format
bool ParseConfigFile(const std::string& filePath, const std::string& category,
                     std::vector<CollectItem>& outItems, std::string& errMsg);

// Load all 13 distro config files from configDir
bool LoadDistroConfigs(const std::string& configDir, std::vector<CollectItem>& outItems,
                       std::string& errMsg);

// Built-in fallback collection profile when external config directory is absent (--standalone)
std::vector<CollectItem> BuildBuiltinFallbackProfile(const std::string& distroId);

} // namespace sdk
