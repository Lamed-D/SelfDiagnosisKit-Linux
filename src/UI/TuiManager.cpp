#include "UI/TuiManager.h"
#include "Core/Types.h"
#include "Engine/RuleCodec.h"

#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>

namespace sdk {

namespace fs = std::filesystem;

namespace {

bool CommandExists(const char* name) {
    const char* pathEnv = std::getenv("PATH");
    if (!pathEnv) return false;
    for (const auto& dir : SplitString(pathEnv, ':')) {
        if (dir.empty()) continue;
        std::string full = dir + "/" + name;
        if (access(full.c_str(), X_OK) == 0) return true;
    }
    return false;
}

std::string ReadPasswordHiddenCli(const std::string& prompt) {
    std::cout << prompt << std::flush;
    struct termios oldt{}, newt{};
    bool changed = false;
    if (tcgetattr(STDIN_FILENO, &oldt) == 0) {
        newt = oldt;
        newt.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        if (tcsetattr(STDIN_FILENO, TCSANOW, &newt) == 0) changed = true;
    }

    std::string pw;
    std::getline(std::cin, pw);
    if (changed) tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    std::cout << "\n";
    return pw;
}

} // namespace

TuiManager::TuiManager() {
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        backend_ = UiBackend::PlainCli;
    } else if (CommandExists("dialog")) {
        backend_ = UiBackend::Dialog;
    } else if (CommandExists("whiptail")) {
        backend_ = UiBackend::Whiptail;
    } else {
        backend_ = UiBackend::PlainCli;
    }
}

const char* TuiManager::BackendName() const {
    switch (backend_) {
        case UiBackend::Dialog:   return "dialog";
        case UiBackend::Whiptail: return "whiptail";
        case UiBackend::PlainCli: return "cli";
    }
    return "cli";
}

bool TuiManager::RunDialogCommand(const std::vector<std::string>& args,
                                  std::string& stderrOut, int& exitStatus) {
    int pipefd[2];
    if (pipe(pipefd) != 0) return false;

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return false;
    }

    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);

        std::vector<char*> argv;
        argv.reserve(args.size() + 1);
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        execvp(argv[0], argv.data());
        _exit(127);
    }

    close(pipefd[1]);
    stderrOut.clear();
    char buf[512];
    ssize_t n = 0;
    while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
        stderrOut.append(buf, static_cast<size_t>(n));
    }
    close(pipefd[0]);

    int st = 0;
    waitpid(pid, &st, 0);
    exitStatus = WIFEXITED(st) ? WEXITSTATUS(st) : 1;
    stderrOut = Trim(stderrOut);
    return true;
}

MenuAction TuiManager::ShowMainMenu() {
    if (backend_ == UiBackend::Dialog || backend_ == UiBackend::Whiptail) {
        std::string tool = (backend_ == UiBackend::Dialog) ? "dialog" : "whiptail";
        std::string choice;
        int rc = 0;
        RunDialogCommand({
            tool, "--title", "SelfDiagnosisKit-Linux v" SDK_VERSION,
            "--menu", "실행할 작업을 선택하세요:",
            "16", "62", "5",
            "1", "diagnosis    (증거 수집 및 해킹 진단)",
            "2", "collect      (증거 데이터 수집만 수행)",
            "3", "select rules (진단 룰 파일 설정)",
            "4", "view rules   (진단 룰 파일 내용 보기)",
            "5", "exit         (종료)"
        }, choice, rc);

        if (rc != 0) return MenuAction::Exit;
        if (choice == "1") return MenuAction::Diagnosis;
        if (choice == "2") return MenuAction::Collect;
        if (choice == "3") return MenuAction::SelectRules;
        if (choice == "4") return MenuAction::ViewRules;
        return MenuAction::Exit;
    }

    // Plain CLI menu fallback
    std::cout << "\n=============================================\n"
              << "  SelfDiagnosisKit-Linux v" << SDK_VERSION << "\n"
              << "=============================================\n"
              << "  1. diagnosis    (증거 수집 + 해킹 진단)\n"
              << "  2. collect      (증거 수집)\n"
              << "  3. select rules (룰 파일 설정)\n"
              << "  4. view rules   (룰 파일 보기)\n"
              << "  0. exit         (종료)\n"
              << "---------------------------------------------\n"
              << "선택 [1]: " << std::flush;

    std::string line;
    if (!std::getline(std::cin, line)) return MenuAction::Exit;
    line = Trim(line);
    if (line.empty() || line == "1") return MenuAction::Diagnosis;
    if (line == "2") return MenuAction::Collect;
    if (line == "3") return MenuAction::SelectRules;
    if (line == "4") return MenuAction::ViewRules;
    return MenuAction::Exit;
}

bool TuiManager::PromptPassword(std::string& passwordOut) {
    while (true) {
        std::string pw1, pw2;
        if (backend_ == UiBackend::Dialog || backend_ == UiBackend::Whiptail) {
            std::string tool = (backend_ == UiBackend::Dialog) ? "dialog" : "whiptail";
            int rc = 0;
            RunDialogCommand({
                tool, "--title", "결과 파일 암호 설정",
                "--passwordbox", "결과 압축파일 암호를 입력하세요 (10자 이상, 영문+숫자+특수문자):",
                "10", "68"
            }, pw1, rc);
            if (rc != 0) return false;

            std::string reason;
            if (!ValidatePasswordPolicy(pw1, reason)) {
                ShowMessage("암호 정책 오류", reason);
                continue;
            }

            RunDialogCommand({
                tool, "--title", "결과 파일 암호 확인",
                "--passwordbox", "확인을 위해 암호를 한 번 더 입력하세요:",
                "10", "68"
            }, pw2, rc);
            if (rc != 0) return false;

            if (pw1 != pw2) {
                ShowMessage("암호 불일치", "입력한 두 암호가 일치하지 않습니다. 다시 입력하세요.");
                continue;
            }
            passwordOut = pw1;
            return true;
        }

        // Plain CLI password prompt
        std::cout << "\n[결과 압축파일 암호 설정] (10자 이상, 영문+숫자+특수문자 포함, 취소는 Ctrl+D)\n";
        pw1 = ReadPasswordHiddenCli("암호 입력: ");
        if (!std::cin) return false;

        std::string reason;
        if (!ValidatePasswordPolicy(pw1, reason)) {
            std::cout << "[오류] " << reason << "\n";
            continue;
        }
        pw2 = ReadPasswordHiddenCli("암호 확인: ");
        if (!std::cin) return false;
        if (pw1 != pw2) {
            std::cout << "[오류] 암호가 일치하지 않습니다. 다시 시도하세요.\n";
            continue;
        }
        passwordOut = pw1;
        return true;
    }
}

bool TuiManager::ShowSelectRules(const std::string& rulesDir, const std::string& rulesConfPath) {
    auto allRules = ListAllRuleFiles(rulesDir);
    if (allRules.empty()) {
        ShowMessage("룰 없음", "룰 디렉터리에 .yar 파일이 없습니다: " + rulesDir);
        return false;
    }

    auto current = LoadOrInitRulesConf(rulesDir, rulesConfPath);
    std::set<std::string> curSet(current.begin(), current.end());

    if (backend_ == UiBackend::Dialog || backend_ == UiBackend::Whiptail) {
        std::string tool = (backend_ == UiBackend::Dialog) ? "dialog" : "whiptail";
        std::vector<std::string> args = {
            tool, "--title", "진단 룰 선택 (Space로 토글, Enter로 저장)",
            "--checklist", "진단에 적용할 룰을 선택하세요:",
            "22", "74", "14"
        };
        for (const auto& r : allRules) {
            args.push_back(r);
            args.push_back("");
            args.push_back(curSet.count(r) ? "ON" : "OFF");
        }
        std::string sel;
        int rc = 0;
        RunDialogCommand(args, sel, rc);
        if (rc != 0) return false;

        std::vector<std::string> chosen;
        std::istringstream iss(sel);
        std::string tok;
        while (iss >> tok) {
            if (tok.size() >= 2 && tok.front() == '"' && tok.back() == '"') {
                tok = tok.substr(1, tok.size() - 2);
            }
            if (!tok.empty()) chosen.push_back(tok);
        }
        return SaveRulesConf(rulesConfPath, chosen);
    }

    // Plain CLI fallback
    std::cout << "\n[룰 목록 (" << rulesDir << ")]\n";
    for (size_t i = 0; i < allRules.size(); ++i) {
        std::cout << "  " << (i + 1) << ". [" << (curSet.count(allRules[i]) ? "X" : " ") << "] "
                  << allRules[i] << "\n";
    }
    std::cout << "모두 선택(all) 또는 번호 목록(예: 1,2,3) 입력 [유지=Enter]: " << std::flush;
    std::string input;
    if (!std::getline(std::cin, input)) return false;
    input = Trim(input);
    if (input.empty()) return true;
    if (ToLower(input) == "all") {
        return SaveRulesConf(rulesConfPath, allRules);
    }
    std::vector<std::string> chosen;
    for (const auto& p : SplitString(input, ',')) {
        try {
            size_t idx = std::stoul(Trim(p));
            if (idx >= 1 && idx <= allRules.size()) chosen.push_back(allRules[idx - 1]);
        } catch (...) {}
    }
    return SaveRulesConf(rulesConfPath, chosen);
}

void TuiManager::ShowViewRules(const std::string& rulesDir) {
    auto allRules = ListAllRuleFiles(rulesDir);
    if (allRules.empty()) {
        ShowMessage("룰 없음", "룰 디렉터리에 .yar 파일이 없습니다: " + rulesDir);
        return;
    }

    while (true) {
        std::string selectedName;
        if (backend_ == UiBackend::Dialog || backend_ == UiBackend::Whiptail) {
            std::string tool = (backend_ == UiBackend::Dialog) ? "dialog" : "whiptail";
            std::vector<std::string> args = {
                tool, "--title", "진단 룰 보기",
                "--menu", "내용을 확인할 룰을 선택하세요:",
                "22", "74", "14"
            };
            for (size_t i = 0; i < allRules.size(); ++i) {
                args.push_back(std::to_string(i + 1));
                args.push_back(allRules[i]);
            }
            std::string choice;
            int rc = 0;
            RunDialogCommand(args, choice, rc);
            if (rc != 0) break;
            try {
                size_t idx = std::stoul(choice);
                if (idx >= 1 && idx <= allRules.size()) selectedName = allRules[idx - 1];
            } catch (...) { break; }
        } else {
            std::cout << "\n[룰 파일 보기] (0=돌아가기)\n";
            for (size_t i = 0; i < allRules.size(); ++i) {
                std::cout << "  " << (i + 1) << ". " << allRules[i] << "\n";
            }
            std::cout << "번호 선택: " << std::flush;
            std::string line;
            if (!std::getline(std::cin, line)) break;
            size_t idx = 0;
            try { idx = std::stoul(Trim(line)); } catch (...) { break; }
            if (idx == 0 || idx > allRules.size()) break;
            selectedName = allRules[idx - 1];
        }

        if (selectedName.empty()) break;
        DecodedRuleFile rf;
        std::string err;
        fs::path fullPath = fs::path(rulesDir) / selectedName;
        if (!LoadRuleFile(fullPath.string(), rf, err)) {
            ShowMessage("오류", err);
            continue;
        }

        if (backend_ == UiBackend::Dialog || backend_ == UiBackend::Whiptail) {
            std::string tmpPath = "/tmp/selfdiag_rule_view_" + std::to_string(getpid()) + ".txt";
            {
                std::ofstream ofs(tmpPath);
                ofs << rf.source;
            }
            std::string tool = (backend_ == UiBackend::Dialog) ? "dialog" : "whiptail";
            std::string dummy;
            int rc = 0;
            RunDialogCommand({tool, "--title", selectedName, "--textbox", tmpPath, "24", "78"}, dummy, rc);
            std::error_code ec;
            fs::remove(tmpPath, ec);
        } else {
            std::cout << "\n--- " << selectedName << " ---\n" << rf.source << "\n---------------------\n";
        }
    }
}

void TuiManager::PrintProgress(const std::string& phase, int percent, const std::string& detail) {
    if (percent < 0) percent = 0;
    if (percent > 100) percent = 100;
    int bars = percent / 5;
    std::string bar(static_cast<size_t>(bars), '#');
    bar.append(static_cast<size_t>(20 - bars), '-');
    std::cout << "\r[" << phase << "] [" << bar << "] " << percent << "%  "
              << detail.substr(0, 48) << "          " << std::flush;
    if (percent >= 100) std::cout << "\n";
}

void TuiManager::ShowMessage(const std::string& title, const std::string& message) {
    if (backend_ == UiBackend::Dialog || backend_ == UiBackend::Whiptail) {
        std::string tool = (backend_ == UiBackend::Dialog) ? "dialog" : "whiptail";
        std::string dummy;
        int rc = 0;
        RunDialogCommand({tool, "--title", title, "--msgbox", message, "10", "64"}, dummy, rc);
    } else {
        std::cout << "\n[" << title << "] " << message << "\n";
    }
}

} // namespace sdk
