#include "Report/ReportGenerator.h"

#include <filesystem>
#include <fstream>
#include <sstream>

namespace sdk {

namespace fs = std::filesystem;

namespace {

const char* BadgeClass(RiskLevel lvl) {
    switch (lvl) {
        case RiskLevel::Serious: return "badge-serious";
        case RiskLevel::Warning: return "badge-warning";
        case RiskLevel::Normal:  return "badge-normal";
    }
    return "badge-normal";
}

void WriteFindingsSectionHtml(std::ostream& os,
                              const std::string& headingHtml,
                              const std::vector<const RuleScanResult*>& items) {
    os << "<section class=\"card\">\n"
       << "  <h2>" << headingHtml << " (" << items.size() << "건)</h2>\n";
    if (items.empty()) {
        os << "  <p class=\"muted\">탐지된 항목이 없습니다.</p>\n</section>\n";
        return;
    }

    os << "  <table>\n"
       << "    <thead><tr>"
       << "<th style=\"width:6%\">No</th>"
       << "<th style=\"width:22%\">탐지명</th>"
       << "<th style=\"width:24%\">설명</th>"
       << "<th>내용</th>"
       << "</tr></thead>\n    <tbody>\n";

    int idx = 1;
    for (const auto* r : items) {
        os << "      <tr>\n"
           << "        <td class=\"center\">" << idx++ << "</td>\n"
           << "        <td><strong>" << EscapeHtml(r->meta.title) << "</strong><br>"
           << "<span class=\"sub\">" << EscapeHtml(r->meta.fileName) << "</span></td>\n"
           << "        <td>" << EscapeHtml(r->meta.desc) << "</td>\n"
           << "        <td>";
        if (r->findings.empty()) {
            os << "<span class=\"muted\">출력데이터 없음</span>";
        } else {
            os << "<ul class=\"finding-list\">";
            size_t shown = 0;
            for (const auto& f : r->findings) {
                if (shown >= 30) {
                    os << "<li class=\"muted\">... 외 " << (r->findings.size() - shown) << "건 생략</li>";
                    break;
                }
                os << "<li><code>" << EscapeHtml(f.renderedExport) << "</code></li>";
                ++shown;
            }
            os << "</ul>";
        }
        os << "</td>\n      </tr>\n";
    }
    os << "    </tbody>\n  </table>\n</section>\n";
}

} // namespace

bool ReportGenerator::WriteHtmlReport(const DiagnosisReport& report, const std::string& path) {
    std::ofstream os(path);
    if (!os) return false;

    std::vector<const RuleScanResult*> seriousList;
    std::vector<const RuleScanResult*> warningList;
    std::vector<const RuleScanResult*> normalMatchedList;
    for (const auto& r : report.results) {
        if (!r.matched) continue;
        if (r.meta.score >= 2) seriousList.push_back(&r);
        else if (r.meta.score == 1) warningList.push_back(&r);
        else normalMatchedList.push_back(&r);
    }

    os << R"(<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Linux 해킹진단 보고서 - )" << EscapeHtml(report.system.hostname) << R"(</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Malgun Gothic", "Noto Sans KR", sans-serif;
         background: #f4f6f9; color: #1f2937; line-height: 1.55; padding: 24px; }
  .wrap { max-width: 1200px; margin: 0 auto; }
  header { background: linear-gradient(135deg, #1e3a5f 0%, #0f172a 100%); color: #fff;
           padding: 28px 32px; border-radius: 12px; margin-bottom: 20px; display: flex;
           justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; }
  header h1 { font-size: 24px; font-weight: 700; }
  header p { opacity: 0.85; font-size: 13px; margin-top: 4px; }
  .card { background: #fff; border-radius: 10px; padding: 22px 24px; margin-bottom: 18px;
          box-shadow: 0 2px 8px rgba(15,23,42,0.06); border: 1px solid #e5e7eb; }
  h2 { font-size: 17px; color: #111827; margin-bottom: 14px; padding-bottom: 8px;
       border-bottom: 2px solid #e5e7eb; }
  .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; }
  .stat { border-radius: 8px; padding: 16px; text-align: center; border: 1px solid #e5e7eb; background: #f9fafb; }
  .stat .num { font-size: 28px; font-weight: 800; margin-top: 4px; }
  .stat .lbl { font-size: 13px; color: #4b5563; font-weight: 600; }
  .txt-normal  { color: #15803d; }
  .txt-warning { color: #b45309; }
  .txt-serious { color: #b91c1c; }
  .badge-normal  { background: #dcfce7; color: #166534; padding: 6px 16px; border-radius: 999px; font-weight: 700; }
  .badge-warning { background: #fef3c7; color: #92400e; padding: 6px 16px; border-radius: 999px; font-weight: 700; }
  .badge-serious { background: #fee2e2; color: #991b1b; padding: 6px 16px; border-radius: 999px; font-weight: 700; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { border: 1px solid #e5e7eb; padding: 9px 11px; text-align: left; vertical-align: top; word-break: break-all; }
  thead th { background: #f1f5f9; color: #1e293b; font-weight: 700; }
  .kv th { width: 16%; background: #f8fafc; font-weight: 600; color: #334155; }
  .kv td { width: 34%; }
  .center { text-align: center; }
  .muted { color: #6b7280; font-size: 13px; }
  .sub { color: #64748b; font-size: 11px; }
  .finding-list { list-style: disc; padding-left: 18px; }
  .finding-list li { margin-bottom: 4px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px;
         background: #f8fafc; padding: 1px 4px; border-radius: 4px; color: #0f172a; }
  footer { text-align: center; color: #6b7280; font-size: 12px; margin-top: 24px; }
</style>
</head>
<body>
<div class="wrap">
<header>
  <div>
    <h1>Linux 해킹진단 결과 보고서</h1>
    <p>SelfDiagnosisKit-Linux v)" << SDK_VERSION << R"( | 대상: )" << EscapeHtml(report.system.hostname)
       << " (" << EscapeHtml(report.system.ipAddress) << R"()</p>
  </div>
  <div><span class=")" << BadgeClass(report.overallLevel) << R"(">종합 위험도: )"
       << RiskLevelKorean(report.overallLevel) << R"(</span></div>
</header>

<section class="card">
  <h2>진단 요약</h2>
  <div class="summary-grid">
    <div class="stat"><div class="lbl">전체 검사 룰</div><div class="num">)" << report.totalRules << R"(</div></div>
    <div class="stat"><div class="lbl txt-serious">심각 (Serious)</div><div class="num txt-serious">)" << report.seriousCount << R"(</div></div>
    <div class="stat"><div class="lbl txt-warning">주의 (Warning)</div><div class="num txt-warning">)" << report.warningCount << R"(</div></div>
    <div class="stat"><div class="lbl txt-normal">정상 (Normal)</div><div class="num txt-normal">)" << report.normalCount << R"(</div></div>
  </div>
</section>

<section class="card">
  <h2>시스템 정보</h2>
  <table class="kv">
    <tr><th>IP 주소</th><td>)" << EscapeHtml(report.system.ipAddress) << R"(</td><th>호스트 명</th><td>)" << EscapeHtml(report.system.hostname) << R"(</td></tr>
    <tr><th>OS 정보</th><td>)" << EscapeHtml(report.system.osPrettyName) << R"(</td><th>커널 / 아키텍처</th><td>)" << EscapeHtml(report.system.kernelRelease + " (" + report.system.arch + ")") << R"(</td></tr>
    <tr><th>로그인 계정</th><td>)" << EscapeHtml(report.system.loginAccount) << R"(</td><th>타임존</th><td>)" << EscapeHtml(report.system.timezone) << R"(</td></tr>
    <tr><th>수집시간</th><td>)" << EscapeHtml(report.system.collectTime) << R"(</td><th>분석시간</th><td>)" << EscapeHtml(report.system.analysisTime) << R"(</td></tr>
  </table>
</section>
)";

    // Account Info table (matching original Linux report)
    os << "<section class=\"card\">\n  <h2>계정 정보</h2>\n";
    if (report.system.accounts.empty()) {
        os << "  <p class=\"muted\">수집된 계정 정보가 없습니다.</p>\n";
    } else {
        os << "  <table>\n    <thead><tr>"
           << "<th>계정</th><th>UID</th><th>그룹</th><th>디렉토리</th><th>쉘</th>"
           << "</tr></thead>\n    <tbody>\n";
        for (const auto& acc : report.system.accounts) {
            os << "      <tr><td>" << EscapeHtml(acc.username)
               << "</td><td>" << acc.uid
               << "</td><td>" << EscapeHtml(acc.groupName)
               << "</td><td>" << EscapeHtml(acc.homeDir)
               << "</td><td>" << EscapeHtml(acc.shell) << "</td></tr>\n";
        }
        os << "    </tbody>\n  </table>\n";
    }
    os << "</section>\n";

    // Findings tables
    WriteFindingsSectionHtml(os, "검출결과 : <span class=\"txt-serious\">심각</span>", seriousList);
    WriteFindingsSectionHtml(os, "검출결과 : <span class=\"txt-warning\">주의</span>", warningList);
    if (!normalMatchedList.empty()) {
        WriteFindingsSectionHtml(os, "검출결과 : <span class=\"txt-normal\">정보/정상</span>", normalMatchedList);
    }

    // Cross-Artifact Correlation Section
    if (!report.correlations.empty()) {
        os << "<section class=\"card\">\n  <h2>교차 아티팩트 연관 분석</h2>\n"
           << "  <table>\n    <thead><tr><th>분류</th><th>지표</th><th>연관 탐지 룰</th><th>증거 파일</th></tr></thead>\n    <tbody>\n";
        for (const auto& c : report.correlations) {
            os << "      <tr><td>" << EscapeHtml(c.category)
               << "</td><td><code>" << EscapeHtml(c.indicator) << "</code></td><td>";
            for (size_t i = 0; i < c.rules.size(); ++i) {
                if (i) os << ", ";
                os << EscapeHtml(c.rules[i]);
            }
            os << "</td><td>";
            for (size_t i = 0; i < c.files.size(); ++i) {
                if (i) os << "<br>";
                os << "<code>" << EscapeHtml(c.files[i]) << "</code>";
            }
            os << "</td></tr>\n";
        }
        os << "    </tbody>\n  </table>\n</section>\n";
    }

    os << "<footer>Generated by SelfDiagnosisKit-Linux v" << SDK_VERSION
       << " at " << EscapeHtml(report.system.analysisTime) << "</footer>\n"
       << "</div>\n</body>\n</html>\n";
    return os.good();
}

bool ReportGenerator::WriteJsonReport(const DiagnosisReport& report, const std::string& path) {
    std::ofstream os(path);
    if (!os) return false;

    os << "{\n"
       << "  \"version\": \"" << SDK_VERSION << "\",\n"
       << "  \"overall_level\": \"" << RiskLevelEnglish(report.overallLevel) << "\",\n"
       << "  \"summary\": {\n"
       << "    \"total_rules\": " << report.totalRules << ",\n"
       << "    \"serious\": " << report.seriousCount << ",\n"
       << "    \"warning\": " << report.warningCount << ",\n"
       << "    \"normal\": " << report.normalCount << ",\n"
       << "    \"errors\": " << report.errorCount << "\n"
       << "  },\n"
       << "  \"system\": {\n"
       << "    \"distro\": \"" << EscapeJson(report.system.distroId) << "\",\n"
       << "    \"os\": \"" << EscapeJson(report.system.osPrettyName) << "\",\n"
       << "    \"kernel\": \"" << EscapeJson(report.system.kernelRelease) << "\",\n"
       << "    \"arch\": \"" << EscapeJson(report.system.arch) << "\",\n"
       << "    \"hostname\": \"" << EscapeJson(report.system.hostname) << "\",\n"
       << "    \"ip\": \"" << EscapeJson(report.system.ipAddress) << "\",\n"
       << "    \"login_account\": \"" << EscapeJson(report.system.loginAccount) << "\",\n"
       << "    \"timezone\": \"" << EscapeJson(report.system.timezone) << "\",\n"
       << "    \"collect_time\": \"" << EscapeJson(report.system.collectTime) << "\",\n"
       << "    \"analysis_time\": \"" << EscapeJson(report.system.analysisTime) << "\"\n"
       << "  },\n"
       << "  \"results\": [\n";

    for (size_t i = 0; i < report.results.size(); ++i) {
        const auto& r = report.results[i];
        if (i > 0) os << ",\n";
        os << "    {\n"
           << "      \"file\": \"" << EscapeJson(r.meta.fileName) << "\",\n"
           << "      \"rule\": \"" << EscapeJson(r.meta.ruleName) << "\",\n"
           << "      \"title\": \"" << EscapeJson(r.meta.title) << "\",\n"
           << "      \"desc\": \"" << EscapeJson(r.meta.desc) << "\",\n"
           << "      \"module\": \"" << EscapeJson(r.meta.moduleName) << "\",\n"
           << "      \"score\": " << r.meta.score << ",\n"
           << "      \"matched\": " << (r.matched ? "true" : "false") << ",\n"
           << "      \"had_error\": " << (r.hadError ? "true" : "false") << ",\n"
           << "      \"error\": \"" << EscapeJson(r.errorMessage) << "\",\n"
           << "      \"findings\": [";
        for (size_t j = 0; j < r.findings.size(); ++j) {
            const auto& f = r.findings[j];
            if (j > 0) os << ",";
            os << "\n        {\"path\": \"" << EscapeJson(f.filePath)
               << "\", \"line\": " << f.lineNumber
               << ", \"offset\": " << f.offset
               << ", \"export\": \"" << EscapeJson(f.renderedExport) << "\"}";
        }
        os << (r.findings.empty() ? "]\n" : "\n      ]\n") << "    }";
    }

    os << "\n  ],\n  \"correlations\": [\n";
    for (size_t i = 0; i < report.correlations.size(); ++i) {
        const auto& c = report.correlations[i];
        if (i > 0) os << ",\n";
        os << "    {\"category\": \"" << EscapeJson(c.category)
           << "\", \"indicator\": \"" << EscapeJson(c.indicator)
           << "\", \"rule_count\": " << c.rules.size()
           << ", \"file_count\": " << c.files.size() << "}";
    }
    os << "\n  ]\n}\n";
    return os.good();
}

bool ReportGenerator::WriteTextReport(const DiagnosisReport& report, const std::string& path) {
    std::ofstream os(path);
    if (!os) return false;

    os << "=================================================================\n"
       << " Linux Hacking Diagnosis Report (SelfDiagnosisKit-Linux v" << SDK_VERSION << ")\n"
       << "=================================================================\n"
       << "Host / IP     : " << report.system.hostname << " / " << report.system.ipAddress << "\n"
       << "OS / Kernel   : " << report.system.osPrettyName << " (" << report.system.kernelRelease << ")\n"
       << "Collect Time  : " << report.system.collectTime << "\n"
       << "Analysis Time : " << report.system.analysisTime << "\n"
       << "Overall Level : " << RiskLevelKorean(report.overallLevel)
       << " (" << RiskLevelEnglish(report.overallLevel) << ")\n"
       << "Summary       : Total=" << report.totalRules
       << " Serious=" << report.seriousCount
       << " Warning=" << report.warningCount
       << " Normal=" << report.normalCount
       << " Error=" << report.errorCount << "\n"
       << "=================================================================\n\n";

    for (const auto& r : report.results) {
        if (!r.matched) continue;
        const char* sev = r.meta.score >= 2 ? "SERIOUS" : (r.meta.score == 1 ? "WARNING" : "NORMAL");
        os << "[" << sev << "] " << r.meta.title << " (" << r.meta.fileName << ")\n"
           << "  Desc: " << r.meta.desc << "\n";
        for (const auto& f : r.findings) {
            os << "  - " << f.renderedExport << "\n";
        }
        os << "\n";
    }
    return os.good();
}

bool ReportGenerator::WriteYaraLog(const DiagnosisReport& report, const std::string& path) {
    std::ofstream os(path);
    if (!os) return false;

    os << "# SelfDiagnosisKit-Linux yara.log (" << report.system.analysisTime << ")\n";
    for (const auto& r : report.results) {
        const char* status = r.hadError ? "errorRule" : (r.matched ? "trueRule" : "falseRule");
        os << "[" << status << "] score=" << r.meta.score
           << " file=" << r.meta.fileName
           << " title=" << r.meta.title;
        if (r.hadError) {
            os << " error=" << r.errorMessage;
        } else if (r.matched) {
            os << " hits=" << r.findings.size();
        }
        os << "\n";
        if (r.matched) {
            for (const auto& f : r.findings) {
                os << "    " << f.renderedExport << "\n";
            }
        }
    }
    return os.good();
}

bool ReportGenerator::WriteAll(const DiagnosisReport& report,
                               const std::string& outputDir,
                               ReportArtifacts& outPaths,
                               std::string& errMsg) {
    std::error_code ec;
    fs::create_directories(outputDir, ec);

    std::string prefix = report.outputPrefix.empty()
                             ? ("linux_report_" + FormatTimestampCompactNow())
                             : report.outputPrefix;

    outPaths.htmlPath    = (fs::path(outputDir) / (prefix + ".html")).string();
    outPaths.jsonPath    = (fs::path(outputDir) / (prefix + "_report.json")).string();
    outPaths.txtPath     = (fs::path(outputDir) / (prefix + "_report.txt")).string();
    outPaths.yaraLogPath = (fs::path(outputDir) / "yara.log").string();

    if (!WriteHtmlReport(report, outPaths.htmlPath)) {
        errMsg = "Failed to write HTML report: " + outPaths.htmlPath;
        return false;
    }
    if (!WriteJsonReport(report, outPaths.jsonPath)) {
        errMsg = "Failed to write JSON report: " + outPaths.jsonPath;
        return false;
    }
    if (!WriteTextReport(report, outPaths.txtPath)) {
        errMsg = "Failed to write TXT report: " + outPaths.txtPath;
        return false;
    }
    if (!WriteYaraLog(report, outPaths.yaraLogPath)) {
        errMsg = "Failed to write yara.log: " + outPaths.yaraLogPath;
        return false;
    }
    return true;
}

} // namespace sdk
