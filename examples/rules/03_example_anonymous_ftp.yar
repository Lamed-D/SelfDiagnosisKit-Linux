import "lineparse"

rule example_anonymous_ftp_enabled
{
    meta:
        title = "[예제] 익명(Anonymous) FTP 활성화 점검"
        desc = "실행 중인 FTP 데몬 설정에서 anonymous_enable=YES 활성화 여부 확인"
        author = "SelfDiagnosisKit-Linux"
        date = "2026-12-25"
        module = "lineparse"
        target = "Volatile"
        filename = "/^ps_dmp$/"
        score = 1
        export = "FTP 설정([CONFIGFILE]) 익명 접속 허용: [DATA]"

    condition:
        lineparse.CheckAnonymousFTP("ftpd") >= 1
}
