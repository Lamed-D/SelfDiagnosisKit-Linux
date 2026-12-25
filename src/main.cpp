#include "Collector/ConfigParser.h"
#include "Collector/LinuxCollector.h"
#include "Core/ArchiveUtil.h"
#include "Core/OsDetect.h"
#include "Core/Types.h"
#include "Engine/RuleCodec.h"
#include "Engine/YaraScanner.h"
#include "Report/ReportGenerator.h"
#include "SelfTest/SelfTest.h"
#include "UI/TuiManager.h"

#include <signal.h>
#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {

void PrintUsage(const char* prog) {
    std::cout << "SelfDiagnosisKit-Linux v" << SDK_VERSION << "\n"
              << "Linux 포렌식 아티팩트 수집 및 YARA 다중 모듈 해킹진단도구\n\n"
              << "사용법:\n"
              << "  " << prog << "                          대화형 TUI 모드 (dialog/whiptail/CLI)\n"
              << "  " << prog << " --diagnosis [옵션]       증거 수집 + YARA 진단 + 보고서 생성\n"
              << "  " << prog << " --collect [옵션]         증거 수집 + 암호화 압축만 수행\n"
              << "  " << prog << " --analyze <경로> [옵션]  기존 CollectFile 폴더 또는 .tar.gz(.enc) 오프라인 진단\n"
              << "  " << prog << " --check <파일|디렉터리>  탐지 룰 구문 검사 (success/warning/_error_)\n"
              << "  " << prog << " --check-detail <경로>    탐지 룰 상세 구문 검사 (obf_yara check_detail 호환)\n"
              << "  " << prog << " --encode-rules <원본> <출력>  평문 .yar 룰을 Base64 인코딩\n"
              << "  " << prog << " --decode-rules <원본> <출력>  Base64 .yar 룰을 평문 디코딩\n"
              << "  " << prog << " --selftest [로그파일]    자동 자가진단 테스트 실행\n\n"
              << "옵션:\n"
              << "  --rules <dir>       탐지 룰 디렉터리 (기본: ./rules 또는 ./examples/rules)\n"
              << "  --config <dir>      배포판 수집 설정 디렉터리 (기본: 자동 감지)\n"
              << "  --distro <name>     배포판 강제 지정 (ubuntu|kali|centos|redhat|rocky|amazon|oracle)\n"
              << "  --out <dir>         결과 출력 디렉터리 (기본: 현재 디렉터리)\n"
              << "  --password <pw>     압축파일 암호 (10자 이상 영문+숫자+특수문자)\n"
              << "  --no-password       암호 없이 .tar.gz 생성\n"
              << "  --no-archive        수집 후 압축 생략\n"
              << "  --no-root-check     root 권한 검사 생략 (테스트/컨테이너용)\n"
              << "  -h, --help          도움말 출력\n"
              << "  -v, --version       버전 출력\n";
}

int PrintAndReturn(sdk::ExitCode code, const std::string& extra = "") {
    if (!extra.empty()) {
        std::cerr << "[" << sdk::ExitCodeMessage(code) << "] " << extra << "\n";
    }
    std::cout << "selfdiag exit " << static_cast<int>(code) << " (" << sdk::ExitCodeMessage(code) << ")\n";
    return static_cast<int>(code);
}

std::string ResolveRulesDir(const std::string& explicitDir) {
    std::error_code ec;
    if (!explicitDir.empty()) return explicitDir;
    if (fs::is_directory("./rules", ec) && !sdk::ListAllRuleFiles("./rules").empty()) return "./rules";
    if (fs::is_directory("./examples/rules", ec) && !sdk::ListAllRuleFiles("./examples/rules").empty()) return "./examples/rules";
    return "./rules";
}

int RunCheckCommand(const std::string& targetPath, bool detail) {
    sdk::YaraScanner scanner;
    std::error_code ec;
    std::vector<fs::path> files;
    if (fs::is_regular_file(targetPath, ec)) {
        files.push_back(targetPath);
    } else if (fs::is_directory(targetPath, ec)) {
        for (const auto& entry : fs::directory_iterator(targetPath, ec)) {
            if (entry.is_regular_file(ec) && entry.path().extension() == ".yar") {
                files.push_back(entry.path());
            }
        }
        std::sort(files.begin(), files.end());
    } else {
        std::cerr << "Path not found: " << targetPath << "\n";
        return static_cast<int>(sdk::ExitCode::YaraRuleNotExist);
    }

    int errCount = 0;
    for (const auto& fp : files) {
        auto r = scanner.CheckRuleSyntax(fp.string());
        const char* label = "success";
        if (r.status == sdk::SyntaxCheckStatus::Error) {
            label = "_error_";
            ++errCount;
        } else if (r.status == sdk::SyntaxCheckStatus::Warning) {
            label = "warning";
        }
        std::cout << fp.filename().string() << " : " << label << "\n";
        if (detail) {
            for (const auto& w : r.warnings) std::cout << "  [warning] " << w << "\n";
            for (const auto& e : r.errors)   std::cout << "  [error]   " << e << "\n";
        }
    }
    return errCount == 0 ? 0 : static_cast<int>(sdk::ExitCode::YaraError);
}

int RunDiagnosisFlow(const sdk::CollectOptions& colOpts,
                     const std::string& rulesDir,
                     const std::string& rulesConfPath,
                     bool runYara,
                     sdk::TuiManager* tui) {
    // Ignore Ctrl+C during active collection & diagnosis (Manual 3.6 & 3.7)
    struct sigaction sa{};
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, nullptr);

    sdk::LinuxCollector collector;
    auto colRes = collector.Run(colOpts, [&](int pct, const std::string& detail) {
        if (tui) tui->PrintProgress("수집", pct, detail);
    });
    if (colRes.exitCode != sdk::ExitCode::Ok) {
        return PrintAndReturn(colRes.exitCode, colRes.errorMessage);
    }

    if (!runYara) {
        std::cout << "[완료] 증거 수집 완료: " << (colRes.archivePath.empty() ? colRes.collectDir : colRes.archivePath) << "\n";
        return PrintAndReturn(sdk::ExitCode::Ok);
    }

    auto selected = sdk::LoadOrInitRulesConf(rulesDir, rulesConfPath);
    if (selected.empty()) {
        return PrintAndReturn(sdk::ExitCode::YaraRuleNotExist, "No .yar rules found in: " + rulesDir);
    }

    sdk::YaraScanner scanner;
    sdk::DiagnosisReport report;
    sdk::ExitCode scanRc = scanner.ScanAllRules(
        rulesDir, selected, colRes.collectDir, colRes.system, colRes.outputPrefix, report,
        [&](int pct, const std::string& rname) {
            if (tui) tui->PrintProgress("진단", pct, rname);
        });
    if (scanRc != sdk::ExitCode::Ok) {
        return PrintAndReturn(scanRc);
    }

    sdk::ReportArtifacts artifacts;
    std::string repErr;
    if (!sdk::ReportGenerator::WriteAll(report, colOpts.outputDir, artifacts, repErr)) {
        return PrintAndReturn(sdk::ExitCode::YaraError, repErr);
    }

    std::cout << "\n========================================\n"
              << "  진단 완료 (종합 위험도: " << sdk::RiskLevelKorean(report.overallLevel) << ")\n"
              << "  심각: " << report.seriousCount
              << " | 주의: " << report.warningCount
              << " | 정상: " << report.normalCount << "\n"
              << "  HTML 보고서: " << artifacts.htmlPath << "\n"
              << "  JSON 보고서: " << artifacts.jsonPath << "\n"
              << "  YARA 로그  : " << artifacts.yaraLogPath << "\n";
    if (!colRes.archivePath.empty()) {
        std::cout << "  증거 아카이브: " << colRes.archivePath << "\n";
    }
    std::cout << "========================================\n";
    return PrintAndReturn(sdk::ExitCode::Ok);
}

int RunOfflineAnalyzeFlow(const std::string& inputPath,
                          const std::string& rulesDir,
                          const std::string& rulesConfPath,
                          const std::string& outputDir,
                          const std::string& password,
                          sdk::TuiManager* tui) {
    std::error_code ec;
    std::string collectDir;
    fs::path tempExtract;

    if (fs::is_directory(inputPath, ec)) {
        if (fs::is_directory(fs::path(inputPath) / "CollectFile", ec)) {
            collectDir = (fs::path(inputPath) / "CollectFile").string();
        } else {
            collectDir = inputPath;
        }
    } else if (fs::is_regular_file(inputPath, ec)) {
        tempExtract = fs::temp_directory_path(ec) / ("selfdiag_analyze_" + std::to_string(getpid()));
        fs::remove_all(tempExtract, ec);
        std::string err;
        if (!sdk::ExtractMaybeEncryptedArchive(inputPath, tempExtract.string(), password, err)) {
            return PrintAndReturn(sdk::ExitCode::CompressionError, err);
        }
        if (fs::is_directory(tempExtract / "CollectFile", ec)) {
            collectDir = (tempExtract / "CollectFile").string();
        } else {
            collectDir = tempExtract.string();
        }
    } else {
        return PrintAndReturn(sdk::ExitCode::ConfigDirNotExist, "Analyze target not found: " + inputPath);
    }

    auto selected = sdk::LoadOrInitRulesConf(rulesDir, rulesConfPath);
    if (selected.empty()) {
        if (!tempExtract.empty()) fs::remove_all(tempExtract, ec);
        return PrintAndReturn(sdk::ExitCode::YaraRuleNotExist, "No .yar rules found in: " + rulesDir);
    }

    sdk::SystemProfile prof = sdk::DetectSystemProfile();
    // Refresh accounts from collected evidence if available
    fs::path colPasswd = fs::path(collectDir) / "NonVolatile" / "etc" / "passwd";
    fs::path colGroup  = fs::path(collectDir) / "NonVolatile" / "etc" / "group";
    if (fs::is_regular_file(colPasswd, ec)) {
        prof.accounts = sdk::LoadAccountsFromPasswd(colPasswd.string(),
                                                    fs::is_regular_file(colGroup, ec) ? colGroup.string() : "");
    }

    std::string prefix = "offline_" + fs::path(inputPath).stem().string() + "_" + sdk::FormatTimestampCompactNow();
    sdk::YaraScanner scanner;
    sdk::DiagnosisReport report;
    sdk::ExitCode rc = scanner.ScanAllRules(
        rulesDir, selected, collectDir, prof, prefix, report,
        [&](int pct, const std::string& rname) {
            if (tui) tui->PrintProgress("오프라인 진단", pct, rname);
        });

    if (!tempExtract.empty()) fs::remove_all(tempExtract, ec);
    if (rc != sdk::ExitCode::Ok) return PrintAndReturn(rc);

    sdk::ReportArtifacts artifacts;
    std::string repErr;
    if (!sdk::ReportGenerator::WriteAll(report, outputDir, artifacts, repErr)) {
        return PrintAndReturn(sdk::ExitCode::YaraError, repErr);
    }

    std::cout << "[오프라인 진단 완료] 종합 위험도: " << sdk::RiskLevelKorean(report.overallLevel)
              << " (심각=" << report.seriousCount << ", 주의=" << report.warningCount << ")\n"
              << "  HTML 보고서: " << artifacts.htmlPath << "\n"
              << "  JSON 보고서: " << artifacts.jsonPath << "\n";
    return PrintAndReturn(sdk::ExitCode::Ok);
}

} // namespace

int main(int argc, char* argv[]) {
    std::vector<std::string> args(argv + 1, argv + argc);

    // Drop-in compatibility with `obf_yara check <file>` and `obf_yara check_detail <file>`
    if (args.size() >= 2 && (args[0] == "check" || args[0] == "check_detail")) {
        return RunCheckCommand(args[1], args[0] == "check_detail");
    }

    bool modeDiagnosis = false;
    bool modeCollect   = false;
    bool modeAnalyze   = false;
    bool modeSelfTest  = false;
    bool noRootCheck   = false;
    bool noPassword    = false;
    bool noArchive     = false;

    std::string analyzePath;
    std::string selfTestLog;
    std::string rulesDirExplicit;
    std::string configDir;
    std::string distroOverride;
    std::string outputDir = ".";
    std::string password;

    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        if (a == "-h" || a == "--help") {
            PrintUsage(argv[0]);
            return 0;
        } else if (a == "-v" || a == "--version") {
            std::cout << "SelfDiagnosisKit-Linux v" << SDK_VERSION << "\n";
            return 0;
        } else if (a == "--selftest") {
            modeSelfTest = true;
            if (i + 1 < args.size() && !args[i + 1].empty() && args[i + 1][0] != '-') {
                selfTestLog = args[++i];
            }
        } else if (a == "--diagnosis" || a == "--scan") {
            modeDiagnosis = true;
        } else if (a == "--collect") {
            modeCollect = true;
        } else if (a == "--analyze" && i + 1 < args.size()) {
            modeAnalyze = true;
            analyzePath = args[++i];
        } else if (a == "--check" && i + 1 < args.size()) {
            return RunCheckCommand(args[i + 1], false);
        } else if (a == "--check-detail" && i + 1 < args.size()) {
            return RunCheckCommand(args[i + 1], true);
        } else if (a == "--encode-rules" && i + 2 < args.size()) {
            std::string err;
            if (!sdk::EncodeRulesDirectory(args[i + 1], args[i + 2], err)) {
                return PrintAndReturn(sdk::ExitCode::YaraError, err);
            }
            std::cout << "Encoded rules: " << args[i + 1] << " -> " << args[i + 2] << "\n";
            return 0;
        } else if (a == "--decode-rules" && i + 2 < args.size()) {
            std::string err;
            if (!sdk::DecodeRulesDirectory(args[i + 1], args[i + 2], err)) {
                return PrintAndReturn(sdk::ExitCode::YaraError, err);
            }
            std::cout << "Decoded rules: " << args[i + 1] << " -> " << args[i + 2] << "\n";
            return 0;
        } else if (a == "--rules" && i + 1 < args.size()) {
            rulesDirExplicit = args[++i];
        } else if (a == "--config" && i + 1 < args.size()) {
            configDir = args[++i];
        } else if (a == "--distro" && i + 1 < args.size()) {
            distroOverride = args[++i];
        } else if (a == "--out" && i + 1 < args.size()) {
            outputDir = args[++i];
        } else if (a == "--password" && i + 1 < args.size()) {
            password = args[++i];
        } else if (a == "--no-password") {
            noPassword = true;
        } else if (a == "--no-archive") {
            noArchive = true;
        } else if (a == "--no-root-check") {
            noRootCheck = true;
        } else {
            std::cerr << "Unknown option: " << a << "\n";
            PrintUsage(argv[0]);
            return 2;
        }
    }

    if (modeSelfTest) {
        return sdk::RunSelfTest(selfTestLog);
    }

    std::string rulesDir = ResolveRulesDir(rulesDirExplicit);
    std::string rulesConfPath = "./rules.conf";
    sdk::TuiManager tui;

    if (modeAnalyze) {
        return RunOfflineAnalyzeFlow(analyzePath, rulesDir, rulesConfPath, outputDir, password, &tui);
    }

    // Kernel compatibility check (Manual 3.1 / ExitCode 11)
    std::string kver;
    if (!sdk::CheckKernelSupported(kver)) {
        return PrintAndReturn(sdk::ExitCode::YaraNotSupported, "Kernel too old: " + kver);
    }

    // Root privilege check (Manual 3.1 / ExitCode 1)
    if (!noRootCheck && geteuid() != 0) {
        return PrintAndReturn(sdk::ExitCode::NeedRootPrivilege,
                              "루트(root) 권한으로 실행하세요 (또는 테스트 시 --no-root-check 사용).");
    }

    sdk::CollectOptions colOpts;
    colOpts.workDir        = ".";
    colOpts.configDir      = configDir;
    colOpts.outputDir      = outputDir;
    colOpts.distroOverride = distroOverride;
    colOpts.createArchive  = !noArchive;
    colOpts.password       = noPassword ? "" : password;

    // Non-interactive CLI mode
    if (modeDiagnosis || modeCollect) {
        if (!noPassword && !noArchive && !password.empty()) {
            std::string reason;
            if (!sdk::ValidatePasswordPolicy(password, reason)) {
                return PrintAndReturn(sdk::ExitCode::UserCancelled, reason);
            }
        }
        return RunDiagnosisFlow(colOpts, rulesDir, rulesConfPath, modeDiagnosis, &tui);
    }

    // Interactive TUI mode (dialog / whiptail / CLI)
    while (true) {
        sdk::MenuAction act = tui.ShowMainMenu();
        if (act == sdk::MenuAction::Exit) {
            return PrintAndReturn(sdk::ExitCode::UserCancelled);
        } else if (act == sdk::MenuAction::SelectRules) {
            tui.ShowSelectRules(rulesDir, rulesConfPath);
        } else if (act == sdk::MenuAction::ViewRules) {
            tui.ShowViewRules(rulesDir);
        } else if (act == sdk::MenuAction::Diagnosis || act == sdk::MenuAction::Collect) {
            if (!noPassword && !noArchive && colOpts.password.empty()) {
                if (!tui.PromptPassword(colOpts.password)) {
                    return PrintAndReturn(sdk::ExitCode::UserCancelled);
                }
            }
            return RunDiagnosisFlow(colOpts, rulesDir, rulesConfPath,
                                    act == sdk::MenuAction::Diagnosis, &tui);
        }
    }
}
