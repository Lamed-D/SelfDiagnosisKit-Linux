# SelfDiagnosisKit-Linux

**Linux 휘발성·비휘발성 포렌식 아티팩트 수집, `libyara` + 커스텀 모듈(`lineparse` / `utmp`) 기반 침해 탐지, 교차 연관 분석 보고서를 단일 정적 바이너리(`selfdiag`)로 제공하는 Linux 자가진단 도구입니다.**

- **버전**: `v0.1.0`
- **플랫폼**: Linux `x86_64` / `aarch64` (Alpine musl 100% 정적 ELF 바이너리 — glibc 버전 무관)
- **지원 배포판**: Ubuntu, Kali, CentOS, RHEL, Rocky, Amazon Linux, Oracle Linux (Debian/AlmaLinux/Fedora 자동 호환)

---

## 주요 기능

| 영역 | 기능 요약 |
|---|---|
| **대화형 TUI + 헤드리스 CLI** | `dialog` → `whiptail` → ANSI CLI 자동 전환(`diagnosis`, `collect`, `select rules`, `view rules`) + 서버 자동화용 CLI(`--diagnosis`, `--collect`, `--analyze`, `--check-detail`, `--selftest`) |
| **배포판별 13종 수집 프로파일** | `system`, `process`, `network`, `login`, `user`, `autorun`, `package`, `storage`, `binary`, `browser`, `etclog`, `weblog`, `addition` 설정 파일 100% 호환 + 외장 설정 미존재 시 내장 프로파일 자동 폴백 |
| **네이티브 포렌식 수집기** | `_process_`, `_binfiles_`, `_yum_`, `_apache_`, `_nginx_`, `_tomcat_`, `_mariadb_`, `_mysqldb_`, `_postgresqldb_` 내장 처리 + `/proc/<pid>/exe` inode 중복 제거 복사(삭제된 실행 바이너리 포함) + `LD_PRELOAD` / SSH `authorized_keys` / `journalctl` / 컨테이너 런타임 아티팩트 |
| **무의존성 암호화 아카이브 & 해시** | 외부 `tar`/`zip`/`sha256sum` 없이 순수 C++ POSIX USTAR `.tar.gz` + **OpenSSL AES-256-CBC (PBKDF2-HMAC-SHA256 100,000회)** 암호화/복호화 + SHA-256 / SHA-1 / MD5 무결성 매니페스트(`integrity.json`) |
| **YARA 엔진 & 커스텀 모듈** | 표준 `libyara 4.x`(`elf`, `pe`, `math`, `time`, `string`, `console`) + **`lineparse`**(`SearchLine` 1·2인자, `CountInSecond`, `CheckAnonymousFTP`) + **`utmp`**(`utmp.count` 384바이트 바이너리 `utmp`/`wtmp`/`btmp` 파서) + 평문·Base64 `.yar` 자동 인식 |
| **다중 포맷 보고서 & 연관 분석** | 반응형 한글 HTML 보고서(시스템 정보·계정 정보·심각/주의/정상 표·교차 아티팩트 연관 분석) + SIEM용 JSON + TXT + `yara.log` |

---

## 빠른 사용법

```bash
# 실행 권한 부여
chmod +x selfdiag

# 1. 대화형 TUI 실행 (root 권한 권장)
sudo ./selfdiag

# 2. 헤드리스 원스톱 진단 (수집 → AES-256 암호화 압축 → YARA 분석 → HTML/JSON 보고서)
sudo ./selfdiag --diagnosis --rules ./examples/rules --out ./out --password "StrongPass!2026"

# 3. 증거 수집만 수행
sudo ./selfdiag --collect --out ./out --password "StrongPass!2026"

# 4. 수집된 폴더 또는 암호화 아카이브(.tar.gz.enc) 오프라인 분석
./selfdiag --analyze ./out/ubuntu_host_10.0.0.1_20261225.tar.gz.enc \
  --rules ./examples/rules --out ./report --password "StrongPass!2026"

# 5. 탐지 룰 구문 검증 (obf_yara check_detail 호환)
./selfdiag --check-detail ./examples/rules

# 6. Base64 룰 인코딩 / 디코딩
./selfdiag --encode-rules ./plain_rules ./encoded_rules
./selfdiag --decode-rules ./encoded_rules ./plain_rules

# 7. 자동 자가진단 테스트 (root 불필요)
./selfdiag --selftest selftest.log
```

### 암호화 아카이브 수동 복호화 (OpenSSL CLI 호환)

```bash
openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 \
  -in ubuntu_host_10.0.0.1_20261225.tar.gz.enc \
  -out ubuntu_host_10.0.0.1_20261225.tar.gz
tar xzf ubuntu_host_10.0.0.1_20261225.tar.gz
```

---

## 소스에서 빌드 (Linux)

### Ubuntu / Debian

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libyara-dev libssl-dev zlib1g-dev
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/selfdiag --selftest
```

### Alpine Linux (100% 정적 ELF 바이너리)

```bash
apk add --no-cache build-base cmake pkgconf yara-dev yara-static \
  openssl-dev openssl-libs-static zlib-dev zlib-static linux-headers
cmake -B build-static -DCMAKE_BUILD_TYPE=Release -DSDK_STATIC_BUILD=ON
cmake --build build-static -j
file build-static/selfdiag
./build-static/selfdiag --selftest
```

---

## 종료 코드 (Exit Codes)

| 코드 | 의미 |
|---:|---|
| `0` | 정상 종료 (`OK`) |
| `1` | 루트 권한 필요 (`need root privilege`) |
| `2` | 지원되지 않는 시스템 (`system not support`) |
| `3` | 수집 설정 디렉터리 없음 (`configuration directory not exist`) |
| `4` | 수집 설정 파일 누락 (`configuration file for collecting not exist`) |
| `5` | 저장 공간 부족 (`insufficient storage space`) |
| `7` | 아카이브 압축/암호화 오류 (`result compression error`) |
| `8` | 사용자 취소 (`user intentionally cancelled`) |
| `10` | 해시 생성 오류 (`hash not calculated`) |
| `11` | YARA 미지원 커널 (`yara not supported`) |
| `13` | 탐지 룰 없음 (`yara rule not exist`) |
| `15` | YARA 엔진 실행 오류 (`yara error`) |

---

## 문서

- [아키텍처 및 모듈 설계](docs/ARCHITECTURE.md)
- [Linux 탐지 룰 및 커스텀 모듈(`lineparse` / `utmp`) 명세](docs/RULE_MODULES.md)
- [예제 탐지 룰](examples/rules/)

---

## 라이선스

[MIT License](LICENSE) — Copyright (c) 2026 Lamed-D
