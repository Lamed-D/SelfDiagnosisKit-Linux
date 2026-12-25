#pragma once

#include <string>
#include <vector>

namespace sdk {

enum class UiBackend {
    Dialog,
    Whiptail,
    PlainCli,
};

enum class MenuAction {
    Diagnosis,
    Collect,
    SelectRules,
    ViewRules,
    Exit,
};

class TuiManager {
public:
    TuiManager();

    UiBackend Backend() const { return backend_; }
    const char* BackendName() const;

    // Main menu matching Linux manual 3.2
    MenuAction ShowMainMenu();

    // Password input with 10-char alpha+digit+special policy & double confirmation (Manual 3.5)
    // Returns false if user cancels
    bool PromptPassword(std::string& passwordOut);

    // Interactive rule checklist editor updating rules.conf (Manual 3.3)
    bool ShowSelectRules(const std::string& rulesDir, const std::string& rulesConfPath);

    // Interactive rule viewer (Manual 3.4)
    void ShowViewRules(const std::string& rulesDir);

    // Progress output helper (used during collection & diagnosis)
    void PrintProgress(const std::string& phase, int percent, const std::string& detail);

    void ShowMessage(const std::string& title, const std::string& message);

private:
    UiBackend backend_ = UiBackend::PlainCli;

    bool RunDialogCommand(const std::vector<std::string>& args, std::string& stderrOut, int& exitStatus);
};

} // namespace sdk
