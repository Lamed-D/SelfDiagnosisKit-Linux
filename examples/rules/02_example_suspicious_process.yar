import "lineparse"

private rule deleted_exe_proc
{
    condition:
        lineparse.SearchLine("/\\(deleted\\)/") >= 1
}

private rule shm_exec_proc
{
    condition:
        lineparse.SearchLine("/\\/dev\\/shm\\//") >= 1
}

rule example_suspicious_process_execution
{
    meta:
        title = "[예제] 삭제된 바이너리 또는 /dev/shm 실행 프로세스 탐지"
        desc = "디스크에서 삭제되었거나 /dev/shm 경로에서 실행 중인 의심 프로세스 탐지"
        author = "SelfDiagnosisKit-Linux"
        date = "2026-12-25"
        module = "lineparse"
        target = "Volatile"
        filename = "/(^proclist_dmp$|^proc_detail_dmp$|^ps_dmp$)/"
        score = 2
        export = "[PATH] (line [LINEOFFSET]): [DATA]"

    condition:
        deleted_exe_proc or shm_exec_proc
}
