#include "Engine/RuleCodec.h"
#include "Core/CryptoUtil.h"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <regex>
#include <sstream>

namespace sdk {

namespace fs = std::filesystem;

namespace {

std::string ReadWholeFile(const std::string& path, bool& ok) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        ok = false;
        return {};
    }
    ok = true;
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

bool LooksLikePlaintextYara(const std::string& text) {
    // Plaintext YARA contains `rule <name>` and `condition:`
    return (text.find("rule ") != std::string::npos || text.find("rule\t") != std::string::npos ||
            text.find("import ") != std::string::npos) &&
           text.find("condition") != std::string::npos;
}

} // namespace

std::string UnescapeYaraString(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '\\' && i + 1 < raw.size()) {
            char n = raw[++i];
            switch (n) {
                case '\\': out.push_back('\\'); break;
                case '"':  out.push_back('"'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                default:   out.push_back('\\'); out.push_back(n); break;
            }
        } else {
            out.push_back(raw[i]);
        }
    }
    return out;
}

std::string StripYaraComments(const std::string& src) {
    std::string out;
    out.reserve(src.size());
    bool inStr = false;
    bool inBlock = false;
    bool inLine = false;

    for (size_t i = 0; i < src.size(); ++i) {
        if (inBlock) {
            if (src[i] == '*' && i + 1 < src.size() && src[i + 1] == '/') {
                inBlock = false;
                ++i;
            } else if (src[i] == '\n') {
                out.push_back('\n');
            }
            continue;
        }
        if (inLine) {
            if (src[i] == '\n') {
                inLine = false;
                out.push_back('\n');
            }
            continue;
        }
        if (inStr) {
            out.push_back(src[i]);
            if (src[i] == '\\' && i + 1 < src.size()) {
                out.push_back(src[++i]);
            } else if (src[i] == '"') {
                inStr = false;
            }
            continue;
        }
        if (src[i] == '"') {
            inStr = true;
            out.push_back(src[i]);
        } else if (src[i] == '/' && i + 1 < src.size() && src[i + 1] == '*') {
            inBlock = true;
            ++i;
        } else if (src[i] == '/' && i + 1 < src.size() && src[i + 1] == '/') {
            inLine = true;
            ++i;
        } else {
            out.push_back(src[i]);
        }
    }
    return out;
}

RuleMeta ParseRuleMeta(const std::string& yaraSource, const std::string& filePath) {
    RuleMeta meta;
    meta.filePath = filePath;
    if (!filePath.empty()) {
        meta.fileName = fs::path(filePath).filename().string();
    }

    std::string clean = StripYaraComments(yaraSource);

    // Find all rule headers; prefer the last non-private rule (standard layout has private helper rules first)
    std::regex ruleRe(R"((^|[\s\r\n])(private\s+|global\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^{]*)?\{)");
    std::smatch m;
    size_t searchPos = 0;
    size_t bestBodyStart = std::string::npos;
    std::string bestRuleName;
    bool foundNonPrivate = false;

    std::string::const_iterator begin = clean.cbegin();
    while (std::regex_search(begin + static_cast<std::ptrdiff_t>(searchPos), clean.cend(), m, ruleRe)) {
        std::string quals = m[2].str();
        std::string rname = m[3].str();
        size_t bodyStart = searchPos + static_cast<size_t>(m.position() + m.length());
        bool isPrivate = (quals.find("private") != std::string::npos);

        if (!isPrivate || !foundNonPrivate) {
            bestBodyStart = bodyStart;
            bestRuleName  = rname;
            if (!isPrivate) foundNonPrivate = true;
        }
        searchPos = bodyStart;
    }

    meta.ruleName = bestRuleName;
    if (bestBodyStart == std::string::npos) {
        if (meta.title.empty()) meta.title = meta.fileName;
        return meta;
    }

    // Extract rule body up to matching '}'
    int depth = 1;
    bool inStr = false;
    size_t bodyEnd = bestBodyStart;
    for (size_t i = bestBodyStart; i < clean.size() && depth > 0; ++i) {
        char c = clean[i];
        if (inStr) {
            if (c == '\\' && i + 1 < clean.size()) {
                ++i;
            } else if (c == '"') {
                inStr = false;
            }
            continue;
        }
        if (c == '"') inStr = true;
        else if (c == '{') ++depth;
        else if (c == '}') {
            --depth;
            if (depth == 0) {
                bodyEnd = i;
                break;
            }
        }
    }

    std::string body = clean.substr(bestBodyStart, bodyEnd - bestBodyStart);
    auto metaPos = body.find("meta:");
    if (metaPos == std::string::npos) {
        if (meta.title.empty()) meta.title = !meta.ruleName.empty() ? meta.ruleName : meta.fileName;
        return meta;
    }

    size_t metaStart = metaPos + 5;
    size_t metaEnd = body.size();
    for (const char* sec : {"strings:", "condition:"}) {
        auto p = body.find(sec, metaStart);
        if (p != std::string::npos && p < metaEnd) metaEnd = p;
    }

    std::string metaBlock = body.substr(metaStart, metaEnd - metaStart);
    // Parse key = "value" or key = 123
    size_t pos = 0;
    while (pos < metaBlock.size()) {
        while (pos < metaBlock.size() && std::isspace(static_cast<unsigned char>(metaBlock[pos]))) ++pos;
        if (pos >= metaBlock.size()) break;

        size_t keyStart = pos;
        while (pos < metaBlock.size() &&
               (std::isalnum(static_cast<unsigned char>(metaBlock[pos])) || metaBlock[pos] == '_')) {
            ++pos;
        }
        std::string key = ToLower(metaBlock.substr(keyStart, pos - keyStart));
        while (pos < metaBlock.size() && std::isspace(static_cast<unsigned char>(metaBlock[pos]))) ++pos;
        if (pos >= metaBlock.size() || metaBlock[pos] != '=') {
            while (pos < metaBlock.size() && metaBlock[pos] != '\n') ++pos;
            continue;
        }
        ++pos; // skip '='
        while (pos < metaBlock.size() && std::isspace(static_cast<unsigned char>(metaBlock[pos]))) ++pos;

        std::string val;
        if (pos < metaBlock.size() && metaBlock[pos] == '"') {
            ++pos;
            std::string raw;
            while (pos < metaBlock.size()) {
                if (metaBlock[pos] == '\\' && pos + 1 < metaBlock.size()) {
                    raw.push_back(metaBlock[pos]);
                    raw.push_back(metaBlock[pos + 1]);
                    pos += 2;
                } else if (metaBlock[pos] == '"') {
                    ++pos;
                    break;
                } else {
                    raw.push_back(metaBlock[pos++]);
                }
            }
            val = UnescapeYaraString(raw);
        } else {
            size_t vStart = pos;
            while (pos < metaBlock.size() && metaBlock[pos] != '\n' && metaBlock[pos] != '\r') ++pos;
            val = Trim(metaBlock.substr(vStart, pos - vStart));
        }

        if (key == "desc") meta.desc = val;
        else if (key == "title") meta.title = val;
        else if (key == "author") meta.author = val;
        else if (key == "date") meta.date = val;
        else if (key == "export") meta.exportTpl = val;
        else if (key == "module") meta.moduleName = ToLower(Trim(val));
        else if (key == "target") meta.target = val;
        else if (key == "filename") meta.filenamePattern = val;
        else if (key == "score") {
            try {
                meta.score = std::stoi(val);
            } catch (...) {
                meta.score = 0;
            }
        }
    }

    if (meta.title.empty()) {
        meta.title = !meta.ruleName.empty() ? meta.ruleName : meta.fileName;
    }
    return meta;
}

bool LoadRuleFile(const std::string& filePath, DecodedRuleFile& out, std::string& errMsg) {
    bool ok = false;
    std::string raw = ReadWholeFile(filePath, ok);
    if (!ok) {
        errMsg = "Failed to open rule file: " + filePath;
        return false;
    }

    // Strip UTF-8 BOM if present
    if (raw.size() >= 3 &&
        static_cast<unsigned char>(raw[0]) == 0xEF &&
        static_cast<unsigned char>(raw[1]) == 0xBB &&
        static_cast<unsigned char>(raw[2]) == 0xBF) {
        raw.erase(0, 3);
    }

    out.filePath = filePath;
    out.fileName = fs::path(filePath).filename().string();

    if (LooksLikePlaintextYara(raw)) {
        out.source = raw;
        out.wasBase64 = false;
    } else {
        std::string decoded;
        if (Base64DecodeString(raw, decoded) && LooksLikePlaintextYara(decoded)) {
            out.source = std::move(decoded);
            out.wasBase64 = true;
        } else {
            // Treat as plaintext so compiler can report exact syntax error
            out.source = raw;
            out.wasBase64 = false;
        }
    }

    out.meta = ParseRuleMeta(out.source, filePath);
    return true;
}

bool EncodeRulesDirectory(const std::string& srcDir, const std::string& dstDir, std::string& errMsg) {
    std::error_code ec;
    if (!fs::is_directory(srcDir, ec)) {
        errMsg = "Source rules directory does not exist: " + srcDir;
        return false;
    }
    fs::create_directories(dstDir, ec);
    for (const auto& entry : fs::directory_iterator(srcDir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        if (entry.path().extension() != ".yar") continue;

        DecodedRuleFile rf;
        if (!LoadRuleFile(entry.path().string(), rf, errMsg)) return false;

        std::string b64 = Base64EncodeString(rf.source);
        // Wrap at 76 columns for readability / compatibility
        std::ofstream ofs(fs::path(dstDir) / entry.path().filename(), std::ios::binary);
        if (!ofs) {
            errMsg = "Failed to write encoded rule: " + entry.path().filename().string();
            return false;
        }
        for (size_t i = 0; i < b64.size(); i += 76) {
            ofs << b64.substr(i, 76) << "\n";
        }
    }
    return true;
}

bool DecodeRulesDirectory(const std::string& srcDir, const std::string& dstDir, std::string& errMsg) {
    std::error_code ec;
    if (!fs::is_directory(srcDir, ec)) {
        errMsg = "Source rules directory does not exist: " + srcDir;
        return false;
    }
    fs::create_directories(dstDir, ec);
    for (const auto& entry : fs::directory_iterator(srcDir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        if (entry.path().extension() != ".yar") continue;

        DecodedRuleFile rf;
        if (!LoadRuleFile(entry.path().string(), rf, errMsg)) return false;

        std::ofstream ofs(fs::path(dstDir) / entry.path().filename(), std::ios::binary);
        if (!ofs) {
            errMsg = "Failed to write decoded rule: " + entry.path().filename().string();
            return false;
        }
        ofs << rf.source;
    }
    return true;
}

std::vector<std::string> ListAllRuleFiles(const std::string& rulesDir) {
    std::vector<std::string> names;
    std::error_code ec;
    if (!fs::is_directory(rulesDir, ec)) return names;
    for (const auto& entry : fs::directory_iterator(rulesDir, ec)) {
        if (entry.is_regular_file(ec) && entry.path().extension() == ".yar") {
            names.push_back(entry.path().filename().string());
        }
    }
    std::sort(names.begin(), names.end());
    return names;
}

std::vector<std::string> LoadOrInitRulesConf(const std::string& rulesDir, const std::string& rulesConfPath) {
    std::error_code ec;
    if (!fs::exists(rulesConfPath, ec)) {
        auto all = ListAllRuleFiles(rulesDir);
        if (!all.empty()) {
            SaveRulesConf(rulesConfPath, all);
        }
        return all;
    }

    std::vector<std::string> selected;
    std::ifstream ifs(rulesConfPath);
    std::string line;
    while (std::getline(ifs, line)) {
        std::string s = Trim(line);
        if (s.empty() || s[0] == '#') continue;
        if (fs::exists(fs::path(rulesDir) / s, ec)) {
            selected.push_back(s);
        }
    }
    return selected;
}

bool SaveRulesConf(const std::string& rulesConfPath, const std::vector<std::string>& selectedNames) {
    std::ofstream ofs(rulesConfPath);
    if (!ofs) return false;
    for (const auto& name : selectedNames) {
        ofs << name << "\n";
    }
    return ofs.good();
}

} // namespace sdk
