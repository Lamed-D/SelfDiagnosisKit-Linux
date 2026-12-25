import "utmp"

rule example_utmp_root_remote_login
{
    meta:
        title = "[예제] WTMP/UTMP 외부 원격 root 로그인 이력 점검"
        desc = "바이너리 wtmp/utmp 레코드에서 외부 IPv4 주소로 접속한 root USER_PROCESS 확인"
        author = "SelfDiagnosisKit-Linux"
        date = "2026-12-25"
        module = "utmp"
        target = "NonVolatile/var/log"
        filename = "/^(wtmp|utmp)$/"
        score = 1
        export = "user=[user] host=[host] addr=[address] term=[terminal] time=[time]"

    condition:
        utmp.count("type:USER_PROCESS", "user:root", "address:/^(?!0\\.0\\.0\\.0$|127\\.0\\.0\\.1$)/") >= 1
}
