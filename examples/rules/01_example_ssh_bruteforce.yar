import "lineparse"

rule example_ssh_root_bruteforce
{
    meta:
        title = "[예제] SSH Root 무차별 대입 시도 탐지"
        desc = "60초 이내 root 계정 SSH 로그인 실패 5회 이상 발생 탐지"
        author = "SelfDiagnosisKit-Linux"
        date = "2026-12-25"
        module = "lineparse"
        target = "NonVolatile"
        filename = "/(^auth\\.log$|^secure$|^journal_dmp$)/"
        score = 1
        export = "[PATH] (line [LINEOFFSET]): [DATA]"

    condition:
        lineparse.CountInSecond(5, 60, "/Failed password for root from/") >= 1
}
