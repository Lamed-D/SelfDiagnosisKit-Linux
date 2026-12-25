#include "SelfTest/SelfTest.h"

#include "Collector/ConfigParser.h"
#include "Collector/LinuxCollector.h"
#include "Core/ArchiveUtil.h"
#include "Core/CryptoUtil.h"
#include "Core/OsDetect.h"
#include "Core/Types.h"
#include "Engine/LineParseModule.h"
#include "Engine/RuleCodec.h"
#include "Engine/UtmpModule.h"
#include "Engine/YaraScanner.h"
#include "Report/ReportGenerator.h"

#include <arpa/inet.h>
#include <unistd.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

namespace sdk {

namespace fs = std::filesystem;

namespace {

void WriteLe16(uint8_t* p, int16_t v) {
    uint16_t u = static_cast<uint16_t>(v);
    p[0] = static_cast<uint8_t>(u & 0xFF);
    p[1] = static_cast<uint8_t>((u >> 8) & 0xFF);
}

void WriteLe32(uint8_t* p, int32_t v) {
    uint32_t u = static_cast<uint32_t>(v);
    p[0] = static_cast<uint8_t>(u & 0xFF);
    p[1] = static_cast<uint8_t>((u >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((u >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((u >> 24) & 0xFF);
}

void WriteSyntheticUtmp(const std::string& path) {
    uint8_t rec[UtmpModule::kLinuxUtmpRecordSize]{};
    WriteLe16(rec + 0, 7); // USER_PROCESS
    WriteLe32(rec + 4, 4242);
    std::strncpy(reinterpret_cast<char*>(rec + 8), "pts/0", 31);
    std::strncpy(reinterpret_cast<char*>(rec + 40), "ts/0", 4);
    std::strncpy(reinterpret_cast<char*>(rec + 44), "attacker", 31);
    std::strncpy(reinterpret_cast<char*>(rec + 76), "198.51.100.77", 255);
    WriteLe32(rec + 336, 99);
    WriteLe32(rec + 340, 1735100000); // 2024-12-25 04:13:20 UTC
    struct in_addr addr{};
    inet_pton(AF_INET, "198.51.100.77", &addr);
    std::memcpy(rec + 348, &addr, 4);

    std::ofstream ofs(path, std::ios::binary);
    ofs.write(reinterpret_cast<const char*>(rec), sizeof(rec));
}

} // namespace

int RunSelfTest(const std::string& logPath) {
    std::ostringstream log;
    int passed = 0;
    int failed = 0;

    auto check = [&](const std::string& name, bool cond, const std::string& detail = "") {
        if (cond) {
            ++passed;
            log << "[PASS] " << name;
        } else {
            ++failed;
            log << "[FAIL] " << name;
        }
        if (!detail.empty()) log << " -- " << detail;
        log << "\n";
    };

    log << "=== SelfDiagnosisKit-Linux v" << SDK_VERSION << " Automated Self-Test ===\n";

    std::error_code ec;
    fs::path tmpRoot = fs::temp_directory_path(ec) / ("sdk_linux_selftest_" + std::to_string(getpid()));
    fs::remove_all(tmpRoot, ec);
    fs::create_directories(tmpRoot, ec);

    // 1. OS detection & password policy
    {
        auto prof = DetectSystemProfile();
        check("OS Detection", !prof.distroId.empty() && !prof.hostname.empty() && !prof.kernelRelease.empty(),
              prof.distroId + " / " + prof.hostname + " / " + prof.kernelRelease);

        std::string reason;
        check("Password Policy (weak rejected)", !ValidatePasswordPolicy("short1!", reason));
        check("Password Policy (strong accepted)", ValidatePasswordPolicy("StrongPass!2026", reason));
    }

    // 2. ConfigParser escaping & kinds
    {
        fs::path cfgFile = tmpRoot / "test_cfg.txt";
        {
            std::ofstream ofs(cfgFile);
            ofs << "# comment\n"
                << "true,ps -aux \\| grep ssh,ps_ssh_dmp\n"
                << "true,find /tmp -type f -exec stat {} \\\\\\;,stat_dmp\n"
                << "true,/etc/passwd\n"
                << "true,_process_\n"
                << "false,unhide -d brute,unhide_dmp\n";
        }
        std::vector<CollectItem> items;
        std::string err;
        bool ok = ParseConfigFile(cfgFile.string(), "test", items, err);
        check("ConfigParser load", ok && items.size() == 5, "items=" + std::to_string(items.size()));
        if (items.size() == 5) {
            check("ConfigParser pipe unescape",
                  items[0].kind == CollectItemKind::Command &&
                  items[0].commandOrPath == "ps -aux | grep ssh" &&
                  items[0].outputFile == "ps_ssh_dmp");
            check("ConfigParser find \\; unescape",
                  items[1].kind == CollectItemKind::Command &&
                  items[1].commandOrPath == "find /tmp -type f -exec stat {} \\;");
            check("ConfigParser CopyPath",
                  items[2].kind == CollectItemKind::CopyPath && items[2].commandOrPath == "/etc/passwd");
            check("ConfigParser SpecialFunc",
                  items[3].kind == CollectItemKind::SpecialFunc && items[3].commandOrPath == "_process_");
            check("ConfigParser disabled item", !items[4].enabled);
        }
    }

    // 3. Synthetic CollectFile + YARA (standard + lineparse + utmp + Base64 + check_detail)
    {
        fs::path collectDir = tmpRoot / "CollectFile";
        fs::create_directories(collectDir / "Volatile", ec);
        fs::create_directories(collectDir / "NonVolatile" / "var" / "log", ec);
        fs::create_directories(collectDir / "NonVolatile" / "etc", ec);
        fs::create_directories(collectDir / "NonVolatile" / "var" / "www" / "html", ec);

        // Volatile ps_dmp
        {
            std::ofstream ofs(collectDir / "Volatile" / "ps_dmp");
            ofs << "root 101 0.0 0.1 1234 567 ? Ss 10:00 0:00 /usr/sbin/sshd -D\n"
                << "root 202 0.0 0.1 1234 567 ? Ss 10:01 0:00 /usr/sbin/vsftpd /etc/vsftpd.conf\n"
                << "www  303 0.1 0.2 1234 567 ? S  10:02 0:00 python3 -c import socket,subprocess; 198.51.100.77\n";
        }
        // NonVolatile vsftpd.conf
        {
            std::ofstream ofs(collectDir / "NonVolatile" / "etc" / "vsftpd.conf");
            ofs << "# vsftpd sample config\nlisten=YES\nanonymous_enable=YES\n";
        }
        // NonVolatile auth.log with SSH brute force burst
        {
            std::ofstream ofs(collectDir / "NonVolatile" / "var" / "log" / "auth.log");
            ofs << "Mar  7 20:20:10 srv sshd[100]: Failed password for root from 198.51.100.77 port 50001 ssh2\n"
                << "Mar  7 20:20:14 srv sshd[101]: Failed password for root from 198.51.100.77 port 50002 ssh2\n"
                << "Mar  7 20:20:19 srv sshd[102]: Failed password for root from 198.51.100.77 port 50003 ssh2\n"
                << "Mar  7 20:20:25 srv sshd[103]: Failed password for root from 198.51.100.77 port 50004 ssh2\n";
        }
        // NonVolatile webshell PHP
        {
            std::ofstream ofs(collectDir / "NonVolatile" / "var" / "www" / "html" / "shell.php");
            ofs << "<?php eval(base64_decode($_POST['cmd'])); // 198.51.100.77 ?>\n";
        }
        // NonVolatile binary wtmp
        WriteSyntheticUtmp((collectDir / "NonVolatile" / "var" / "log" / "wtmp").string());

        // Prepare rules directory (mix of plaintext and Base64 rules)
        fs::path rulesDir = tmpRoot / "rules";
        fs::create_directories(rulesDir, ec);

        // Rule 1: lineparse SearchLine (2-arg) + private rule (encoded in Base64!)
        std::string r1Plain = R"(
import "lineparse"
private rule rev_py {
    condition:
        lineparse.SearchLine("/python3/", "/socket/") >= 1
}
rule detect_python_reverse_shell {
    meta:
        title = "Python Reverse Shell Process"
        desc = "Detects python reverse shell in ps_dmp"
        module = "lineparse"
        target = "Volatile"
        filename = "/^ps_dmp$/"
        score = 2
        export = "[PATH] line [LINEOFFSET]: [DATA]"
    condition:
        rev_py
}
)";
        {
            std::ofstream ofs(rulesDir / "01_ps_reverse_b64.yar");
            ofs << Base64EncodeString(r1Plain);
        }

        // Rule 2: lineparse CountInSecond
        {
            std::ofstream ofs(rulesDir / "02_ssh_bruteforce.yar");
            ofs << R"(
import "lineparse"
rule ssh_root_bruteforce {
    meta:
        title = "SSH Root Brute Force"
        desc = "4 or more root SSH failures within 60 seconds"
        module = "lineparse"
        target = "NonVolatile"
        filename = "/^auth\\.log$/"
        score = 2
        export = "[FILENAME] line [LINEOFFSET]: [DATA]"
    condition:
        lineparse.CountInSecond(4, 60, "Failed password for root from") >= 1
}
)";
        }

        // Rule 3: lineparse CheckAnonymousFTP
        {
            std::ofstream ofs(rulesDir / "03_anon_ftp.yar");
            ofs << R"(
import "lineparse"
rule check_anonymous_ftp {
    meta:
        title = "Anonymous FTP Enabled"
        desc = "Detects running FTP daemon with anonymous_enable=YES"
        module = "lineparse"
        target = "Volatile"
        filename = "/^ps_dmp$/"
        score = 1
        export = "FTP config [CONFIGFILE] via [PATH]: [DATA]"
    condition:
        lineparse.CheckAnonymousFTP("ftpd") >= 1
}
)";
        }

        // Rule 4: utmp.count binary parser
        {
            std::ofstream ofs(rulesDir / "04_utmp_login.yar");
            ofs << R"(
import "utmp"
rule suspicious_utmp_login {
    meta:
        title = "Suspicious WTMP Login Record"
        desc = "Detects USER_PROCESS login by attacker account"
        module = "utmp"
        target = "NonVolatile/var/log"
        filename = "/^wtmp$/"
        score = 1
        export = "user=[user] addr=[address] time=[time] term=[terminal]"
    condition:
        utmp.count("type:USER_PROCESS", "user:attacker", "address:198.51.100.77") >= 1
}
)";
        }

        // Rule 5: standard libyara strings rule
        {
            std::ofstream ofs(rulesDir / "05_php_webshell.yar");
            ofs << R"(
rule php_eval_webshell {
    meta:
        title = "PHP Eval Base64 Webshell"
        desc = "Detects eval(base64_decode($_POST...)) webshell pattern"
        target = "NonVolatile"
        filename = "/\\.php$/"
        score = 2
        export = "[PATH] ([IDENTIFIER]): [DATA]"
    strings:
        $s1 = "eval(base64_decode($_POST" ascii nocase
    condition:
        $s1
}
)";
        }

        // Rule 6: invalid syntax rule (for check_detail validation)
        fs::path badRule = tmpRoot / "bad_syntax.yar";
        {
            std::ofstream ofs(badRule);
            ofs << "rule broken { condition: undefined_symbol_xyz }\n";
        }

        YaraScanner scanner;
        auto okCheck = scanner.CheckRuleSyntax((rulesDir / "01_ps_reverse_b64.yar").string());
        auto badCheck = scanner.CheckRuleSyntax(badRule.string());
        check("YARA check_detail (Base64 valid -> success)", okCheck.status == SyntaxCheckStatus::Success);
        check("YARA check_detail (invalid -> _error_)", badCheck.status == SyntaxCheckStatus::Error);

        auto ruleList = LoadOrInitRulesConf(rulesDir.string(), (tmpRoot / "rules.conf").string());
        check("rules.conf auto-init", ruleList.size() == 5, "rules=" + std::to_string(ruleList.size()));

        DiagnosisReport report;
        auto prof = DetectSystemProfile();
        ExitCode rc = scanner.ScanAllRules(rulesDir.string(), ruleList, collectDir.string(),
                                           prof, "selftest_report", report);
        check("YaraScanner ScanAllRules exit OK", rc == ExitCode::Ok);
        check("YARA zero rule compile/runtime errors", report.errorCount == 0,
              "errors=" + std::to_string(report.errorCount));
        check("YARA serious detections (expected 3)", report.seriousCount == 3,
              "serious=" + std::to_string(report.seriousCount));
        check("YARA warning detections (expected 2)", report.warningCount == 2,
              "warning=" + std::to_string(report.warningCount));
        check("YARA overall risk Serious", report.overallLevel == RiskLevel::Serious);
        check("Cross-artifact IPv4 correlation (198.51.100.77)", !report.correlations.empty(),
              "correlations=" + std::to_string(report.correlations.size()));

        // Verify CheckAnonymousFTP captured [CONFIGFILE]
        bool foundConfigFile = false;
        for (const auto& r : report.results) {
            if (r.meta.ruleName == "check_anonymous_ftp" && !r.findings.empty()) {
                foundConfigFile = (r.findings[0].renderedExport.find("/etc/vsftpd.conf") != std::string::npos);
            }
        }
        check("lineparse.CheckAnonymousFTP [CONFIGFILE]", foundConfigFile);

        // 4. Report generation (HTML + JSON + TXT + yara.log)
        ReportArtifacts artifacts;
        std::string repErr;
        bool repOk = ReportGenerator::WriteAll(report, (tmpRoot / "reports").string(), artifacts, repErr);
        check("ReportGenerator WriteAll", repOk &&
              fs::exists(artifacts.htmlPath) &&
              fs::exists(artifacts.jsonPath) &&
              fs::exists(artifacts.txtPath) &&
              fs::exists(artifacts.yaraLogPath));

        // 5. Encrypted tar.gz archive + decrypt + extract round-trip
        std::string archPath = (tmpRoot / "evidence.tar.gz.enc").string();
        std::string archErr;
        bool encOk = CreateEncryptedTarGz(collectDir.string(), archPath, "StrongPass!2026", archErr);
        check("Archive AES-256-CBC tar.gz create", encOk && fs::exists(archPath), archErr);

        fs::path extractDir = tmpRoot / "extracted";
        std::string decErr;
        bool wrongPwRejected = !ExtractMaybeEncryptedArchive(archPath, extractDir.string(), "WrongPass!9999", decErr);
        check("Archive wrong password rejected", wrongPwRejected);

        decErr.clear();
        bool decOk = ExtractMaybeEncryptedArchive(archPath, extractDir.string(), "StrongPass!2026", decErr);
        check("Archive decrypt & extract round-trip",
              decOk && fs::exists(extractDir / "CollectFile" / "Volatile" / "ps_dmp") &&
              fs::exists(extractDir / "CollectFile" / "NonVolatile" / "var" / "log" / "wtmp"),
              decErr);

        // 6. OpenSSL EVP multi-hash check
        FileHashes hashes;
        bool hashOk = ComputeFileHashes(archPath, hashes);
        check("OpenSSL EVP SHA256/SHA1/MD5",
              hashOk && hashes.sha256.size() == 64 && hashes.sha1.size() == 40 && hashes.md5.size() == 32);
    }

    fs::remove_all(tmpRoot, ec);

    log << "\n=== Summary: " << passed << " passed, " << failed << " failed ===\n";

    std::string reportStr = log.str();
    std::cout << reportStr;
    if (!logPath.empty()) {
        std::ofstream ofs(logPath);
        ofs << reportStr;
    }
    return failed == 0 ? 0 : 1;
}

} // namespace sdk
