# SelfDiagnosisKit-Linux 아키텍처

## 디렉터리 구조

```text
SelfDiagnosisKit-Linux/
├── src/
│   ├── Core/        # ExitCode, 패턴 매칭, OpenSSL EVP 해시/AES-256, 순수 C++ USTAR tar.gz, OS 감지
│   ├── Collector/   # 13종 배포판 .txt 파서, 휘발성/비휘발성 수집기, 내장 특수 수집기(_process_ 등)
│   ├── Engine/      # libyara 4.x 래퍼, Base64/평문 룰 코덱, lineparse & utmp 커스텀 모듈
│   ├── Report/      # HTML/JSON/TXT/yara.log 보고서 생성기 + 교차 아티팩트 연관 분석
│   ├── UI/          # dialog / whiptail / Plain CLI 자동 전환 TUI 매니저
│   ├── SelfTest/    # 전체 파이프라인 자동 검증 (--selftest)
│   └── main.cpp     # CLI / TUI / obf_yara 호환 진입점
├── configs/         # 7개 배포판별 13종 수집 프로파일 (ubuntu/kali/centos/redhat/rocky/amazon/oracle)
├── script/          # 보조 포렌식 탐색 스크립트 (copy_exe, find_so, sudo LPE, cloud secret 스캐너)
├── examples/rules/  # 합성 예제 YARA 탐지 룰 (lineparse / utmp / 일반 YARA)
├── docs/            # 아키텍처 및 탐지 룰 모듈 명세
├── .github/workflows/ # CI 빌드·테스트 및 x86_64/aarch64 정적 릴리즈 워크플로
└── CMakeLists.txt
```

## 정적 배포 및 무의존성 설계

- **외부 쉘 도구 의존 최소화**:
  - 해시 계산: `md5sum`/`sha1sum`/`sha256sum` 미설치 환경에서도 OpenSSL EVP로 직접 계산
  - 아카이브/암호화: `tar`/`gzip`/`zip` 미설치 환경에서도 순수 C++ POSIX USTAR `.tar.gz` + OpenSSL AES-256-CBC PBKDF2-SHA256 암호화 직접 수행
  - 정적 링크 빌드(`-DSDK_STATIC_BUILD=ON`, Alpine musl): `glibc` 버전에 무관하게 CentOS 6/7, Ubuntu 12.04~24.04, Rocky 8/9, Amazon Linux 1/2/2023, Oracle Linux 7+에서 단일 실행 파일로 동작
- **업스트림 `libyara` 비수정 통합**:
  - `lineparse.*(...)` 및 `utmp.*(...)` 호출을 `libyara` 외부 정수 변수(`__sdk_call_N`)로 로어링하여 표준 `libyara` 패키지 그대로 모든 YARA 문법(`private rule`, 논리 연산, `elf`, `math`, `time`, `string` 등)과 함께 실행합니다.

## 증거 무결성 및 보안 원칙

- 수집된 증거 디렉터리(`CollectFile/`), 아카이브(`*.tar.gz*`), 보고서(`*.html`, `*.json`, `yara.log`), 실제 운영용 룰(`rules/`)은 `.gitignore`로 버전 관리에서 차단됩니다.
- 클라우드 자격 증명 탐색 스크립트는 원본 키/토큰을 절대 출력하지 않고 마스킹된 형태(`AKIA****************`, `ghp_********`)만 기록합니다.
