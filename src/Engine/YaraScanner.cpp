#include "Engine/YaraScanner.h"
#include "Engine/LineParseModule.h"
#include "Engine/UtmpModule.h"

#include <yara.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <regex>
#include <set>
#include <sstream>

namespace sdk {

namespace fs = std::filesystem;

namespace {

struct ParsedCallArg {
    bool isString = false;
    std::string strVal;
    int64_t intVal = 0;
};

struct CustomCallSite {
    std::string varName;
    std::string moduleName; // "lineparse" or "utmp"
    std::string funcName;   // "SearchLine", "CountInSecond", "CheckAnonymousFTP", "count"
    std::vector<ParsedCallArg> args;
};

struct LoweredRuleSource {
    std::string loweredYara;
    std::vector<CustomCallSite> calls;
    bool usesCustomModule = false;
};

bool IsIdentChar(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

bool ParseCallArgs(const std::string& src, size_t openParen, size_t& closeParen,
                   std::vector<ParsedCallArg>& args) {
    args.clear();
    size_t i = openParen + 1;
    const size_t n = src.size();

    while (i < n) {
        while (i < n && std::isspace(static_cast<unsigned char>(src[i]))) ++i;
        if (i >= n) return false;
        if (src[i] == ')') {
            closeParen = i;
            return true;
        }
        if (src[i] == '"') {
            ++i;
            std::string raw;
            while (i < n) {
                if (src[i] == '\\' && i + 1 < n) {
                    raw.push_back(src[i]);
                    raw.push_back(src[i + 1]);
                    i += 2;
                } else if (src[i] == '"') {
                    ++i;
                    break;
                } else {
                    raw.push_back(src[i++]);
                }
            }
            ParsedCallArg a;
            a.isString = true;
            a.strVal = UnescapeYaraString(raw);
            args.push_back(std::move(a));
        } else {
            size_t start = i;
            while (i < n && src[i] != ',' && src[i] != ')') ++i;
            std::string tok = Trim(src.substr(start, i - start));
            ParsedCallArg a;
            a.isString = false;
            a.strVal = tok;
            try {
                a.intVal = std::stoll(tok, nullptr, 0);
            } catch (...) {
                a.intVal = 0;
            }
            args.push_back(std::move(a));
        }
        while (i < n && std::isspace(static_cast<unsigned char>(src[i]))) ++i;
        if (i < n && src[i] == ',') ++i;
        else if (i < n && src[i] == ')') {
            closeParen = i;
            return true;
        }
    }
    return false;
}

// Lower custom `lineparse.*(...)` and `utmp.*(...)` calls and strip `import "lineparse"` / `import "utmp"`
// into libyara external integer variables `__sdk_call_0`, `__sdk_call_1`, ...
LoweredRuleSource LowerCustomModules(const std::string& rawSource) {
    LoweredRuleSource res;
    std::string src = StripYaraComments(rawSource);

    // Strip `import "lineparse"` and `import "utmp"` while preserving line count
    static const std::regex kCustomImportRe(R"re(\bimport\s+"(lineparse|utmp)")re");
    std::string noImports;
    {
        std::sregex_iterator it(src.begin(), src.end(), kCustomImportRe);
        std::sregex_iterator end;
        size_t lastPos = 0;
        for (; it != end; ++it) {
            noImports.append(src, lastPos, static_cast<size_t>(it->position()) - lastPos);
            res.usesCustomModule = true;
            lastPos = static_cast<size_t>(it->position() + it->length());
        }
        noImports.append(src, lastPos, src.size() - lastPos);
    }

    // Rewrite lineparse.<fn>(...) and utmp.<fn>(...) outside double-quoted strings
    std::string out;
    out.reserve(noImports.size());
    bool inStr = false;
    size_t i = 0;
    const size_t n = noImports.size();

    while (i < n) {
        if (inStr) {
            out.push_back(noImports[i]);
            if (noImports[i] == '\\' && i + 1 < n) {
                out.push_back(noImports[++i]);
            } else if (noImports[i] == '"') {
                inStr = false;
            }
            ++i;
            continue;
        }
        if (noImports[i] == '"') {
            inStr = true;
            out.push_back(noImports[i++]);
            continue;
        }

        // Check for identifier `lineparse.` or `utmp.`
        auto tryMatchMod = [&](const char* modName) -> bool {
            size_t mlen = std::strlen(modName);
            if (i + mlen + 1 >= n) return false;
            if (i > 0 && IsIdentChar(noImports[i - 1])) return false;
            if (noImports.compare(i, mlen, modName) != 0) return false;
            if (noImports[i + mlen] != '.') return false;

            size_t fnStart = i + mlen + 1;
            size_t fnEnd = fnStart;
            while (fnEnd < n && IsIdentChar(noImports[fnEnd])) ++fnEnd;
            if (fnEnd == fnStart) return false;
            std::string fnName = noImports.substr(fnStart, fnEnd - fnStart);

            size_t p = fnEnd;
            while (p < n && std::isspace(static_cast<unsigned char>(noImports[p]))) ++p;
            if (p >= n || noImports[p] != '(') return false;

            size_t closeParen = 0;
            std::vector<ParsedCallArg> args;
            if (!ParseCallArgs(noImports, p, closeParen, args)) return false;

            CustomCallSite site;
            site.varName    = "__sdk_call_" + std::to_string(res.calls.size());
            site.moduleName = modName;
            site.funcName   = fnName;
            site.args       = std::move(args);
            res.calls.push_back(std::move(site));
            res.usesCustomModule = true;

            out += res.calls.back().varName;
            i = closeParen + 1;
            return true;
        };

        if (tryMatchMod("lineparse") || tryMatchMod("utmp")) {
            continue;
        }
        out.push_back(noImports[i++]);
    }

    res.loweredYara = std::move(out);
    return res;
}

struct CompilerDiagState {
    std::vector<std::string> warnings;
    std::vector<std::string> errors;
};

void CompilerCallback(int errorLevel, const char* /*fileName*/, int lineNumber,
                      const YR_RULE* /*rule*/, const char* message, void* userData) {
    auto* state = static_cast<CompilerDiagState*>(userData);
    if (!state) return;
    std::string msg = "line " + std::to_string(lineNumber) + ": " + (message ? message : "");
    if (errorLevel == YARA_ERROR_LEVEL_ERROR) {
        state->errors.push_back(std::move(msg));
    } else if (errorLevel == YARA_ERROR_LEVEL_WARNING) {
        state->warnings.push_back(std::move(msg));
    }
}

struct StandardScanContext {
    std::string displayPath;
    std::string fileName;
    std::string exportTpl;
    std::string expectedMainRule;
    bool matchedMain = false;
    std::vector<MatchFinding> findings;
};

std::string RenderStandardExport(const std::string& exportTpl, const MatchFinding& f) {
    if (exportTpl.empty()) {
        return f.filePath + " [" + f.identifier + " @ " + std::to_string(f.offset) + "]: " + f.matchedData;
    }
    return LineParseModule::RenderExport(exportTpl, f);
}

std::string SanitizePrintableData(const uint8_t* data, size_t len) {
    std::string out;
    size_t maxLen = std::min<size_t>(len, 256);
    out.reserve(maxLen);
    for (size_t i = 0; i < maxLen; ++i) {
        unsigned char c = data[i];
        if (c >= 0x20 && c <= 0x7E) {
            out.push_back(static_cast<char>(c));
        } else if (c == '\t') {
            out.push_back(' ');
        } else if (c >= 0x80) {
            // Preserve UTF-8 multi-byte bytes
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('.');
        }
    }
    return out;
}

int StandardYaraCallback(YR_SCAN_CONTEXT* context, int message, void* messageData, void* userData) {
    if (message != CALLBACK_MSG_RULE_MATCHING) return CALLBACK_CONTINUE;

    auto* ctx = static_cast<StandardScanContext*>(userData);
    auto* rule = static_cast<YR_RULE*>(messageData);
    if (!ctx || !rule) return CALLBACK_CONTINUE;

    // Ignore private rules for top-level match status
    if ((rule->flags & RULE_FLAGS_PRIVATE) != 0) return CALLBACK_CONTINUE;

    ctx->matchedMain = true;

    YR_STRING* str = nullptr;
    bool capturedAnyString = false;
    yr_rule_strings_foreach(rule, str) {
        YR_MATCH* match = nullptr;
        yr_string_matches_foreach(context, str, match) {
            capturedAnyString = true;
            if (ctx->findings.size() < 200) {
                MatchFinding f;
                f.filePath    = ctx->displayPath;
                f.fileName    = ctx->fileName;
                f.offset      = static_cast<uint64_t>(match->offset);
                f.identifier  = str->identifier ? str->identifier : "";
                f.matchedData = SanitizePrintableData(match->data, static_cast<size_t>(match->data_length));
                f.configFile  = "*No ConfigFile*";
                f.renderedExport = RenderStandardExport(ctx->exportTpl, f);
                ctx->findings.push_back(std::move(f));
            }
        }
    }

    if (!capturedAnyString && ctx->findings.size() < 200) {
        MatchFinding f;
        f.filePath   = ctx->displayPath;
        f.fileName   = ctx->fileName;
        f.identifier = rule->identifier ? rule->identifier : "";
        f.matchedData = "matched";
        f.configFile  = "*No ConfigFile*";
        f.renderedExport = RenderStandardExport(ctx->exportTpl, f);
        ctx->findings.push_back(std::move(f));
    }
    return CALLBACK_CONTINUE;
}

int CustomYaraCallback(YR_SCAN_CONTEXT* /*context*/, int message, void* messageData, void* userData) {
    if (message != CALLBACK_MSG_RULE_MATCHING) return CALLBACK_CONTINUE;
    auto* matchedFlag = static_cast<bool*>(userData);
    auto* rule = static_cast<YR_RULE*>(messageData);
    if (rule && (rule->flags & RULE_FLAGS_PRIVATE) == 0 && matchedFlag) {
        *matchedFlag = true;
    }
    return CALLBACK_CONTINUE;
}

// Target enumeration following Manual Table 4 (target + filename semantics)
std::vector<fs::path> EnumerateTargetFiles(const std::string& collectDir,
                                           const std::string& targetRel,
                                           const std::string& filenamePattern) {
    std::vector<fs::path> files;
    std::error_code ec;

    fs::path root = collectDir;
    if (!targetRel.empty()) {
        std::string cleanRel = targetRel;
        while (!cleanRel.empty() && cleanRel.front() == '/') cleanRel.erase(cleanRel.begin());
        fs::path targetPath = root / cleanRel;

        if (fs::is_regular_file(targetPath, ec)) {
            // Manual Table 4: when target points to a specific file, filename is ignored
            files.push_back(targetPath);
            return files;
        }
        if (!fs::is_directory(targetPath, ec)) {
            return files;
        }
        root = targetPath;
    }

    if (!fs::is_directory(root, ec)) return files;

    for (auto it = fs::recursive_directory_iterator(
             root, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        std::string fname = it->path().filename().string();
        if (!filenamePattern.empty()) {
            // Check exact match for literal filename, or regex match when wrapped in /.../
            std::string inner;
            bool ci = false;
            if (IsRegexPattern(filenamePattern, inner, ci)) {
                if (!MatchPattern(fname, filenamePattern)) continue;
            } else {
                if (fname != filenamePattern) continue;
            }
        }
        files.push_back(it->path());
    }

    std::sort(files.begin(), files.end());
    return files;
}

void BuildCorrelations(DiagnosisReport& report) {
    std::map<std::string, std::pair<std::set<std::string>, std::set<std::string>>> ipMap;
    std::map<std::string, std::pair<std::set<std::string>, std::set<std::string>>> binMap;

    static const std::regex kIpv4Re(R"(\b((?:[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])(?:\.(?:\d|[1-9]\d|1\d\d|2[0-4]\d|25[0-5])){3})\b)");
    static const std::regex kPathRe(R"((/(?:tmp|dev/shm|var/tmp|usr/local|opt|home|root|etc)/[A-Za-z0-9._/\-]{2,}))");

    for (const auto& r : report.results) {
        if (!r.matched) continue;
        for (const auto& f : r.findings) {
            std::string text = f.renderedExport + " " + f.matchedData;
            for (std::sregex_iterator it(text.begin(), text.end(), kIpv4Re), end; it != end; ++it) {
                std::string ip = (*it)[1].str();
                if (ip == "127.0.0.1" || ip == "0.0.0.0") continue;
                ipMap[ip].first.insert(r.meta.title);
                ipMap[ip].second.insert(f.filePath);
            }
            for (std::sregex_iterator it(text.begin(), text.end(), kPathRe), end; it != end; ++it) {
                std::string p = (*it)[1].str();
                binMap[p].first.insert(r.meta.title);
                binMap[p].second.insert(f.filePath);
            }
        }
    }

    for (const auto& [ip, pairSet] : ipMap) {
        if (pairSet.first.size() >= 2 || pairSet.second.size() >= 2) {
            CorrelationItem item;
            item.category  = "IPv4";
            item.indicator = ip;
            item.rules.assign(pairSet.first.begin(), pairSet.first.end());
            item.files.assign(pairSet.second.begin(), pairSet.second.end());
            report.correlations.push_back(std::move(item));
        }
    }
    for (const auto& [path, pairSet] : binMap) {
        if (pairSet.first.size() >= 2 || pairSet.second.size() >= 2) {
            CorrelationItem item;
            item.category  = "SuspiciousPath";
            item.indicator = path;
            item.rules.assign(pairSet.first.begin(), pairSet.first.end());
            item.files.assign(pairSet.second.begin(), pairSet.second.end());
            report.correlations.push_back(std::move(item));
        }
    }
}

} // namespace

YaraScanner::YaraScanner() {
    if (yr_initialize() == ERROR_SUCCESS) {
        initialized_ = true;
    }
}

YaraScanner::~YaraScanner() {
    if (initialized_) {
        yr_finalize();
        initialized_ = false;
    }
}

SyntaxCheckResult YaraScanner::CheckRuleSyntax(const std::string& rulePath) {
    SyntaxCheckResult res;
    res.filePath = rulePath;

    DecodedRuleFile decoded;
    std::string loadErr;
    if (!LoadRuleFile(rulePath, decoded, loadErr)) {
        res.status = SyntaxCheckStatus::Error;
        res.errors.push_back(loadErr);
        return res;
    }

    LoweredRuleSource lowered = LowerCustomModules(decoded.source);

    YR_COMPILER* compiler = nullptr;
    if (yr_compiler_create(&compiler) != ERROR_SUCCESS || !compiler) {
        res.status = SyntaxCheckStatus::Error;
        res.errors.push_back("yr_compiler_create failed");
        return res;
    }

    CompilerDiagState diag;
    yr_compiler_set_callback(compiler, CompilerCallback, &diag);

    for (const auto& site : lowered.calls) {
        yr_compiler_define_integer_variable(compiler, site.varName.c_str(), 0);
    }

    int errCount = yr_compiler_add_string(compiler, lowered.loweredYara.c_str(), nullptr);
    yr_compiler_destroy(compiler);

    res.warnings = std::move(diag.warnings);
    res.errors   = std::move(diag.errors);

    if (errCount > 0 || !res.errors.empty()) {
        res.status = SyntaxCheckStatus::Error;
    } else if (!res.warnings.empty()) {
        res.status = SyntaxCheckStatus::Warning;
    } else {
        res.status = SyntaxCheckStatus::Success;
    }
    return res;
}

RuleScanResult YaraScanner::ScanSingleRule(const DecodedRuleFile& rule, const std::string& collectDir) {
    RuleScanResult out;
    out.meta = rule.meta;

    LoweredRuleSource lowered = LowerCustomModules(rule.source);
    bool isCustom = lowered.usesCustomModule ||
                    rule.meta.moduleName == "lineparse" ||
                    rule.meta.moduleName == "utmp";

    auto targetFiles = EnumerateTargetFiles(collectDir, rule.meta.target, rule.meta.filenamePattern);
    if (targetFiles.empty()) {
        return out;
    }

    if (!isCustom) {
        // Standard YARA rule: compile once and scan all target files
        YR_COMPILER* compiler = nullptr;
        if (yr_compiler_create(&compiler) != ERROR_SUCCESS || !compiler) {
            out.hadError = true;
            out.errorMessage = "yr_compiler_create failed";
            return out;
        }
        CompilerDiagState diag;
        yr_compiler_set_callback(compiler, CompilerCallback, &diag);

        if (yr_compiler_add_string(compiler, lowered.loweredYara.c_str(), nullptr) != 0) {
            out.hadError = true;
            out.errorMessage = diag.errors.empty() ? "YARA compile error" : diag.errors.front();
            yr_compiler_destroy(compiler);
            return out;
        }

        YR_RULES* compiledRules = nullptr;
        if (yr_compiler_get_rules(compiler, &compiledRules) != ERROR_SUCCESS || !compiledRules) {
            out.hadError = true;
            out.errorMessage = "yr_compiler_get_rules failed";
            yr_compiler_destroy(compiler);
            return out;
        }
        yr_compiler_destroy(compiler);

        std::error_code ec;
        for (const auto& fp : targetFiles) {
            fs::path rel = fs::relative(fp, collectDir, ec);
            StandardScanContext sctx;
            sctx.displayPath      = ec ? fp.string() : rel.generic_string();
            sctx.fileName         = fp.filename().string();
            sctx.exportTpl        = rule.meta.exportTpl;
            sctx.expectedMainRule = rule.meta.ruleName;

            yr_rules_scan_file(compiledRules, fp.c_str(), SCAN_FLAGS_FAST_MODE,
                               StandardYaraCallback, &sctx, 30);
            if (sctx.matchedMain) {
                out.matched = true;
                for (auto& f : sctx.findings) {
                    if (out.findings.size() < 500) out.findings.push_back(std::move(f));
                }
            }
        }

        yr_rules_destroy(compiledRules);
        return out;
    }

    // Custom module rule (lineparse / utmp):
    // Compile once with external integer variables, then evaluate per target file using yr_scanner_t
    YR_COMPILER* compiler = nullptr;
    if (yr_compiler_create(&compiler) != ERROR_SUCCESS || !compiler) {
        out.hadError = true;
        out.errorMessage = "yr_compiler_create failed";
        return out;
    }
    CompilerDiagState diag;
    yr_compiler_set_callback(compiler, CompilerCallback, &diag);

    for (const auto& site : lowered.calls) {
        yr_compiler_define_integer_variable(compiler, site.varName.c_str(), 0);
    }

    if (yr_compiler_add_string(compiler, lowered.loweredYara.c_str(), nullptr) != 0) {
        out.hadError = true;
        out.errorMessage = diag.errors.empty() ? "YARA custom rule compile error" : diag.errors.front();
        yr_compiler_destroy(compiler);
        return out;
    }

    YR_RULES* compiledRules = nullptr;
    if (yr_compiler_get_rules(compiler, &compiledRules) != ERROR_SUCCESS || !compiledRules) {
        out.hadError = true;
        out.errorMessage = "yr_compiler_get_rules failed";
        yr_compiler_destroy(compiler);
        return out;
    }
    yr_compiler_destroy(compiler);

    YR_SCANNER* scanner = nullptr;
    if (yr_scanner_create(compiledRules, &scanner) != ERROR_SUCCESS || !scanner) {
        yr_rules_destroy(compiledRules);
        out.hadError = true;
        out.errorMessage = "yr_scanner_create failed";
        return out;
    }

    const uint8_t dummyBuf[1] = {0};
    std::error_code ec;

    for (const auto& fp : targetFiles) {
        fs::path rel = fs::relative(fp, collectDir, ec);
        std::string displayPath = ec ? fp.string() : rel.generic_string();

        std::vector<MatchFinding> fileFindings;

        for (const auto& site : lowered.calls) {
            int64_t val = 0;
            auto argStr = [&](size_t idx) -> std::string {
                return idx < site.args.size() ? site.args[idx].strVal : std::string();
            };
            auto argInt = [&](size_t idx, int64_t def) -> int64_t {
                return idx < site.args.size() ? site.args[idx].intVal : def;
            };

            if (site.moduleName == "lineparse") {
                if (site.funcName == "SearchLine") {
                    bool twoArgs = site.args.size() >= 2;
                    val = LineParseModule::SearchLine(fp.string(), displayPath,
                                                      argStr(0), argStr(1), twoArgs, fileFindings);
                } else if (site.funcName == "CountInSecond") {
                    val = LineParseModule::CountInSecond(fp.string(), displayPath,
                                                         argInt(0, 1), argInt(1, 60), argStr(2), fileFindings);
                } else if (site.funcName == "CheckAnonymousFTP") {
                    val = LineParseModule::CheckAnonymousFTP(fp.string(), displayPath,
                                                             collectDir, argStr(0), fileFindings);
                }
            } else if (site.moduleName == "utmp") {
                if (site.funcName == "count") {
                    std::vector<std::string> conds;
                    for (const auto& a : site.args) conds.push_back(a.strVal);
                    val = UtmpModule::Count(fp.string(), displayPath, conds,
                                            rule.meta.exportTpl, fileFindings);
                }
            }

            yr_scanner_define_integer_variable(scanner, site.varName.c_str(), val);
        }

        bool matchedThisFile = false;
        yr_scanner_set_callback(scanner, CustomYaraCallback, &matchedThisFile);
        yr_scanner_scan_mem(scanner, dummyBuf, sizeof(dummyBuf));

        if (matchedThisFile) {
            out.matched = true;
            for (auto& f : fileFindings) {
                if (f.renderedExport.empty()) {
                    f.renderedExport = LineParseModule::RenderExport(rule.meta.exportTpl, f);
                }
                if (out.findings.size() < 500) {
                    out.findings.push_back(std::move(f));
                }
            }
        }
    }

    yr_scanner_destroy(scanner);
    yr_rules_destroy(compiledRules);
    return out;
}

ExitCode YaraScanner::ScanAllRules(const std::string& rulesDir,
                                   const std::vector<std::string>& selectedRuleNames,
                                   const std::string& collectDir,
                                   const SystemProfile& sysProfile,
                                   const std::string& outputPrefix,
                                   DiagnosisReport& reportOut,
                                   ScanProgressCallback progressCb) {
    if (!initialized_) return ExitCode::YaraNotSupported;
    if (selectedRuleNames.empty()) return ExitCode::YaraRuleNotExist;

    reportOut = DiagnosisReport{};
    reportOut.system = sysProfile;
    reportOut.system.analysisTime = FormatTimestampNow();
    reportOut.collectDir = collectDir;
    reportOut.outputPrefix = outputPrefix;
    reportOut.totalRules = static_cast<int>(selectedRuleNames.size());

    for (size_t idx = 0; idx < selectedRuleNames.size(); ++idx) {
        const auto& rname = selectedRuleNames[idx];
        int pct = static_cast<int>((idx * 100) / std::max<size_t>(1, selectedRuleNames.size()));
        if (progressCb) progressCb(pct, rname);

        fs::path fullPath = fs::path(rulesDir) / rname;
        DecodedRuleFile decoded;
        std::string loadErr;
        if (!LoadRuleFile(fullPath.string(), decoded, loadErr)) {
            RuleScanResult errRes;
            errRes.meta.fileName = rname;
            errRes.meta.title = rname;
            errRes.hadError = true;
            errRes.errorMessage = loadErr;
            ++reportOut.errorCount;
            reportOut.results.push_back(std::move(errRes));
            continue;
        }

        RuleScanResult res = ScanSingleRule(decoded, collectDir);
        if (res.hadError) {
            ++reportOut.errorCount;
        } else if (res.matched) {
            if (res.meta.score >= 2) {
                ++reportOut.seriousCount;
            } else if (res.meta.score == 1) {
                ++reportOut.warningCount;
            } else {
                ++reportOut.normalCount;
            }
        } else {
            ++reportOut.normalCount;
        }
        reportOut.results.push_back(std::move(res));
    }

    if (reportOut.seriousCount > 0) {
        reportOut.overallLevel = RiskLevel::Serious;
    } else if (reportOut.warningCount > 0) {
        reportOut.overallLevel = RiskLevel::Warning;
    } else {
        reportOut.overallLevel = RiskLevel::Normal;
    }

    BuildCorrelations(reportOut);

    if (progressCb) progressCb(100, "Diagnosis completed");
    return ExitCode::Ok;
}

} // namespace sdk
