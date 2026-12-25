rule example_php_eval_webshell
{
    meta:
        title = "[예제] PHP 웹쉘 패턴 탐지"
        desc = "PHP 파일 내 eval/assert + base64_decode/system 기반 웹쉘 시그니처 탐지"
        author = "SelfDiagnosisKit-Linux"
        date = "2026-12-25"
        target = "NonVolatile"
        filename = "/\\.php$/"
        score = 2
        export = "[PATH] ([IDENTIFIER] @ [OFFSET]): [DATA]"

    strings:
        $eval_b64 = /eval\s*\(\s*base64_decode\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
        $assert_in = /assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
        $sys_in = /(system|passthru|shell_exec|exec)\s*\(\s*\$_(POST|GET|REQUEST)\s*\[/ nocase

    condition:
        any of them
}
