# RansomGuard

랜섬웨어를 **행위**로 탐지하고, 공격 프로세스를 **Suspend-First로 채증·차단**한 뒤, OS ACL로 보호된 불변 백업에서 **복구**하고 **피해 0**을 검증하는 방어 시스템입니다.

```
불변 백업(icacls) → 실시간 감시 → 행위 신호 4가지(앞 4KB 헤더 포함) → 경보(80점↑)
  → 비동기 Responder(Sysmon + psutil I/O 폴백) → Suspend-First 차단(LOLBins 분기)
  → 자동 복원 → SHA-256 피해 0 검증 → 해시 체인 + MITRE ATT&CK 감사 로그
```

모든 기능은 `main.py` 하나로 실행합니다.

## 주요 보안 아키텍처

1. **앞 4KB 헤더 + 전체 균등 샘플링 이중 엔트로피 분석 (`signals.py`, `detector.py`)**
   - 파일의 앞 4KB 헤더 엔트로피(`head_entropy`)와 전체 엔트로피(`full_entropy`, 256KB 초과 시 균등 스트라이드 샘플링)를 기준선(상대 경로 키)에 함께 저장합니다.
   - `max(delta_full, delta_head)` 기준으로 급증을 판정해 LockBit 계열의 **앞 4KB 헤더 부분 암호화**를 `entropy_mode: "header_4kb"`로 탐지합니다.
   - 미끼 파일(`.xlsx`)은 실제 최소 OOXML 아카이브(`PK\x03\x04` 매직 바이트) 구조로 생성됩니다.

2. **무지연 범인 식별 및 비동기 대응 (`culprit.py`, `detector.py`)**
   - `run` 시작 시점부터 Sysmon 수집을 상시 가동하며, 경보 발생 시 `AlertResponder` 백그라운드 스레드에서 즉시 동기 조회(`_poll_once()`)를 수행해 watchdog 감시 스레드 블로킹을 방지합니다.
   - `r+b` 인플레이스 덮어쓰기(`--partial`) 등으로 Sysmon Event 11/26에서 범인이 잡히지 않으면, 보호 프로세스를 제외한 `psutil` 열린 파일 핸들(`open_files()`) 및 최근 쓰기 바이트 급증(`io_counters().write_bytes`) 폴백으로 범인을 추적합니다.
   - 차단 실패 시 2.5초 쿨다운 후 `alerted` 상태를 자동 해제해 재시도를 허용합니다.

3. **Suspend-First 채증 및 LOLBins 분기 차단 (`blocker.py`)**
   - 부모+자식 프로세스 트리를 먼저 일괄 `suspend()`해 암호화를 즉시 중단한 뒤 채증(`exe`, `cmdline`, `sha256`)하고 마지막에 일괄 `kill()`합니다.
   - `python.exe`, `pythonw.exe`, `powershell.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe` 등 LOLBins는 바이너리 해시(`binary_hash`) 대신 스크립트 파일 또는 정규화된 cmdline 해시(`script_or_cmdline_hash`)로 등록해 Self-DoS를 방지합니다.

4. **Windows ACL 불변 백업 및 자가 레드티밍 (`backup.py`)**
   - `backup_vault/snapshot`과 `manifest.json`에 `icacls`로 쓰기·삭제 거부(`DE,DC,WD,AD,WEA,WA`)를 적용해 읽기(복원)만 허용하는 불변 상태로 잠급니다(프로젝트 내부 `backup_vault/` 하위 경로로 엄격 제한).
   - `python main.py test-vault-acl`로 덮어쓰기·삭제 차단(`PermissionError`)을 검증하고 `T1490` 감사 로그를 기록합니다.

5. **감사 로그 해시 체인 및 MITRE ATT&CK 자동 태깅 (`logger.py`)**
   - `log.jsonl`의 모든 레코드에 `prev_hash`와 정규 JSON 기반 SHA-256 `record_hash`를 연결해 기록하고, 재시작 시에도 마지막 유효 해시에서 체인을 이어갑니다.
   - 이벤트 유형에 따라 `T1486 (Data Encrypted for Impact)`, `T1059 (Command and Scripting Interpreter)`, `T1490 (Inhibit System Recovery)`를 자동 태깅합니다.

## 준비

```bash
pip install -r requirements.txt
```

### Sysmon (권장 — 정밀 범인 식별용)

범인 프로세스는 1차로 Sysmon 기록에서 찾고, Sysmon이 없거나 인플레이스 덮어쓰기로 기록이 누락되면 `psutil` I/O 폴백으로 추적합니다.

1. [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)을 내려받아 압축을 풉니다.
2. **관리자** 터미널에서 설치 + 기록 규칙 적용:
   ```bash
   python main.py sysmon --exe <압축 푼 폴더>\Sysmon64.exe
   ```
   이미 Sysmon이 설치된 PC라면 `--exe` 없이 `python main.py sysmon` (규칙만 갱신).
3. 확인: **관리자** 터미널에서 `python main.py check` — 1~5단계가 모두 정상으로 나오면 됩니다.

기록 규칙은 `test_files` 안의 파일 생성·덮어쓰기(이벤트 11)와 삭제(이벤트 26)만 남깁니다(`python main.py sysmon --show`로 XML 확인).

## 사용법

| 명령 | 하는 일 |
|---|---|
| `python main.py run` | 방어 시작 (불변 백업 → 감시 → 경보 시 차단·복원·검증) |
| `python main.py run --dry-run` | 연습 모드: 죽이지 않고 "죽였을 대상"만 기록 |
| `python main.py setup` | 시험용 더미 파일 + OOXML 미끼 `.xlsx` 생성 (`--count 1000` 가능) |
| `python main.py attack` | 가짜 랜섬웨어 (`--delay 0` 최대 속도, `--evade-canary` 미끼 회피, `--partial` 앞 4KB 부분 암호화) |
| `python main.py backup` | 수동 백업 + `icacls` 불변 잠금 적용 |
| `python main.py vault-unlock` | `backup_vault/` OS ACL 잠금 해제 (수동 정리용) |
| `python main.py test-vault-acl` | 잠긴 `backup_vault/snapshot` 덮어쓰기·삭제 자가 레드티밍 (`T1490` 검증) |
| `python main.py recover` | 수동 복원 + 피해 0 검증 (`--files 이름 ...`으로 선택 복원) |
| `python main.py verify` | 피해 0 검증만 |
| `python main.py verify-log` | `log.jsonl` 해시 체인 무결성 검증 (`VERIFIED` / `TAMPERED`) |
| `python main.py benchmark` | 임계값 스윕(`[40..90]`, `--repeats 3`) 오탐률·피해 반경 측정 (`benchmark_results.csv`, `benchmark_tradeoff.png`) |
| `python main.py ablation` | 임계값 80 고정 5종 모델 피처 제거 실험 (`--repeats 3` 기본, `ablation_results.csv`, `ablation_study.png`) |
| `python main.py blocklist` | 차단 목록 보기 (`--unblock 번호` 오탐 해제, `--clear` 전체 초기화) |
| `python main.py sysmon` | Sysmon에 기록 규칙 적용 / 설치 (관리자 터미널) |
| `python main.py check` | 범인 찾기(Sysmon)가 동작하는지 점검 (관리자 터미널) |

명령별 옵션은 `python main.py <명령> --help`.
오류가 나면 한 줄로 원인을 보여 줍니다. 자세한 내역(traceback)이 필요하면 명령에 `--debug`를 붙이세요.
`python main.py run --quiet`은 파일 하나하나의 변화(흐린 줄)를 화면과 `log.jsonl`에서 뺍니다.

## 시험 순서

터미널 1(관리자 권장):
```bash
python main.py setup
python main.py run
```
**`[감시 시작]`이 뜬 것을 확인한 뒤** 터미널 2:
```bash
python main.py attack
# 또는 부분 암호화 공격 테스트:
python main.py attack --partial
# 또는 미끼 회피 공격 테스트:
python main.py attack --evade-canary
```
방어 시스템은 켜질 때 불변 백업부터 뜨므로 반드시 방어를 먼저 켠 뒤 공격을 실행합니다.
`log.jsonl`에 `alert` → `block` → `recover_done` → `verify(risk_score 0)` 순서로 기록되고 `python main.py verify-log`가 `VERIFIED`를 출력하면 정상입니다.

```text
<타입>(<범위>): <주요 작업 내용 요약>
```

* **타입:** `feat`(기능 추가), `fix`(버그 수정), `refactor`(구조 개선), `tune`(임계값·가중치 조정), `docs`(문서), `chore`(설정·패키지)
* **예시:**
  * `feat: Sysmon 이벤트 기반 공격 프로세스 강제 종료 구현`
  * `tune: 엔트로피 변화량 임계값 +1.2로 조정`
  * `fix: watchdog 이벤트 버퍼링 지연 0.01초로 단축`
## 폴더 구성

```
main.py                 실행 파일 (유일한 입구)
config.json             설정값 (임계값, 가중치 등)
ransomguard/            부품 — 구성 설명은 ransomguard/__init__.py
  detector.py signals.py culprit.py      1. 탐지 (sysmon_setup.py: Sysmon 기록 규칙)
  blocker.py                             2. 차단 (Suspend-First, LOLBins 분기)
  backup.py recover.py verify.py         3. 복구 (icacls 불변 백업, SHA-256 검증)
  config.py logger.py ui.py              공통 (해시 체인 + MITRE ATT&CK 로거)
  testing/                               시험·정량 평가
    setup_test_files.py                  더미 파일 + OOXML 미끼 생성
    attack_sim.py                        가짜 랜섬웨어 (고속 / 미끼 회피 / 앞 4KB 부분 암호화)
    benign_sim.py                        정상 대량 작업 3종 (복사 / ZIP 압축 / 확장자 변경)
    benchmark.py                         임계값 스윕 벤치마크 + Ablation Study
    test_*.py                            단위 테스트 모음

자동으로 생기는 것 (git에 안 올라감)
  test_files/            보호 대상 폴더
  backup_vault/          ACL 잠금 백업 (snapshot/, manifest.json, quarantine/)
  log.jsonl              해시 체인 + MITRE ATT&CK 감사 로그
  blocked_processes.json 차단 목록 (binary_hash / script_or_cmdline_hash)
  benchmark_results.csv / benchmark_tradeoff.png
  ablation_results.csv / ablation_study.png
```

## 안전 원칙

- 읽고 쓰는 곳은 `test_files/`와 `backup_vault/`뿐이며, `icacls` 대상 경로도 프로젝트 내부 `backup_vault/` 하위 경로로만 엄격히 제한합니다.
- 보호 폴더가 이미 공격받은 흔적(미끼 파일 변조, `.locked` 등)이 있으면 백업을 거부해 이전 백업을 지킵니다.
- 복구는 파일을 복사·이동할 뿐 지우지 않습니다. 백업에 없던 파일은 `backup_vault/quarantine/`으로 옮깁니다.
- Windows 핵심 프로세스, 방어 시스템 자신, `main.py`는 차단하지 않습니다.
- 벤치마크·Ablation 실행 중에는 `blocked_processes.json`과 `log.jsonl`을 임시 경로로 격리해 운영 데이터를 오염시키지 않습니다.
