#pragma once

#include "Core/Types.h"

#include <string>
#include <vector>

namespace sdk {

struct DecodedRuleFile {
    std::string filePath;
    std::string fileName;
    std::string source;     // Plaintext UTF-8 YARA source
    bool wasBase64 = false;
    RuleMeta meta;
};

// Load a .yar file, transparently decoding Base64 if encoded, and parse its main rule meta.
bool LoadRuleFile(const std::string& filePath, DecodedRuleFile& out, std::string& errMsg);

// Parse meta fields from plaintext YARA rule source (targeting the non-private rule).
RuleMeta ParseRuleMeta(const std::string& yaraSource, const std::string& filePath = "");

// Strip C/C++ comments from YARA source while preserving line numbers and string literals.
std::string StripYaraComments(const std::string& src);

// Unescape YARA double-quoted string literal content.
std::string UnescapeYaraString(const std::string& raw);

// Encode/decode directories of .yar files (Base64 obfuscation compatible with dist_selfdiag).
bool EncodeRulesDirectory(const std::string& srcDir, const std::string& dstDir, std::string& errMsg);
bool DecodeRulesDirectory(const std::string& srcDir, const std::string& dstDir, std::string& errMsg);

// Manage rules.conf (auto-creates on first run with all .yar files in rulesDir).
std::vector<std::string> ListAllRuleFiles(const std::string& rulesDir);
std::vector<std::string> LoadOrInitRulesConf(const std::string& rulesDir, const std::string& rulesConfPath);
bool SaveRulesConf(const std::string& rulesConfPath, const std::vector<std::string>& selectedNames);

} // namespace sdk
