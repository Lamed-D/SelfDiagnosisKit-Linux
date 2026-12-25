# Linux 탐지 룰 및 커스텀 모듈 명세 (`RULE_MODULES.md`)

`SelfDiagnosisKit-Linux`는 표준 `libyara 4.x` (`elf`, `pe`, `math`, `time`, `string`, `console`, `strings:` 섹션, `private rule`)와 더불어 Linux 포렌식 전용 커스텀 모듈 **`lineparse`** 및 **`utmp`**를 지원합니다. 평문 UTF-8 `.yar` 및 Base64 인코딩 `.yar`를 모두 자동 인식합니다.

## `meta:` 공통 필드

| 필드 | 설명 |
|---|---|
| `title` | 보고서에 표시되는 탐지명 |
| `desc` | 탐지 설명 |
| `author` / `date` | 작성자 및 작성일 |
| `score` | 위험도 (`0`: 정상, `1`: 주의, `2`: 심각) |
| `module` | 커스텀 모듈명 (`"lineparse"` 또는 `"utmp"`, 일반 룰은 생략) |
| `target` | `CollectFile` 기준 상대 디렉터리 또는 파일 경로 (예: `"Volatile"`, `"NonVolatile/var/log"`) |
| `filename` | 대상 파일명 또는 `/정규식/` (예: `"/^auth\.log$/"`, `"/\.php$/"`) |
| `export` | 보고서 출력 포맷 문자열 |

---

## 1. `lineparse` 모듈

멀티라인 텍스트 로그 및 프로세스 덤프 파일을 줄 단위로 분석합니다. 문자열을 `/.../`로 감싸면 정규식(끝에 `i` 추가 시 대소문자 무시)으로 매칭합니다.

### 함수
- `lineparse.SearchLine(pattern)`
  - 각 라인에서 `pattern`과 일치하는 라인 수 반환
- `lineparse.SearchLine(pattern1, pattern2)`
  - 동일 라인에 `pattern1`과 `pattern2`가 모두 일치(AND)하는 라인 수 반환
- `lineparse.CountInSecond(count, seconds, pattern)`
  - `seconds`초 윈도우 내 `pattern`이 `count`회 이상 반복된 버스트 횟수 반환
  - 지원 시간 포맷: `%b %d %H:%M:%S` (syslog), `%Y-%m-%d %H:%M:%S`, `%Y-%m-%dT%H:%M:%S` (ISO-8601 / journalctl)
- `lineparse.CheckAnonymousFTP(daemonPattern)`
  - `ps_dmp`에서 FTP 데몬 라인을 찾고 실행 인자 또는 `NonVolatile/etc/vsftpd.conf` 등에서 주석 제외 `anonymous_enable=YES` 여부를 점검

### 출력 변수 (`export`)
`[PATH]`, `[FILENAME]`, `[OFFSET]`, `[LINEOFFSET]`, `[IDENTIFIER]`, `[DATA]`, `[CONFIGFILE]`

---

## 2. `utmp` 모듈

바이너리 Linux `utmp` / `wtmp` / `btmp` 파일(384바이트 레코드)을 레코드 단위로 파싱합니다.

### 함수
- `utmp.count("항목:값", ...)` (최대 12개 조건 AND 매칭)

### 지원 항목 및 출력 변수
- `type`: `EMPTY`, `RUN_LVL`, `BOOT_TIME`, `NEW_TIME`, `OLD_TIME`, `INIT_PROCESS`, `LOGIN_PROCESS`, `USER_PROCESS`, `DEAD_PROCESS`, `ACCOUNTING`, `SIGNATURE`, `SHUTDOWN_TIME` (`SHOUTDOWN_TIME` 호환)
- `pid`, `terminal`, `id`, `user`, `host`, `termination_status`, `exit_status`, `session`, `time` (`%Y-%m-%d %H:%M:%S UTC`), `address` (IPv4/IPv6)
- 출력 변수: `[type]`, `[pid]`, `[terminal]`, `[id]`, `[user]`, `[host]`, `[termination_status]`, `[exit_status]`, `[session]`, `[time]`, `[address]`, `[PATH]`, `[FILENAME]`

---

## 3. 구문 검사

```bash
./selfdiag --check-detail ./examples/rules
# 또는 obf_yara 호환 형식:
./selfdiag check_detail ./examples/rules/01_example_ssh_bruteforce.yar
```
출력 상태: `success`, `warning`, `_error_`
