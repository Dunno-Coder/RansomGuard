# RansomGuard

랜섬웨어를 **행위**로 탐지하고, 공격 프로세스를 **차단**한 뒤, 자체 백업에서 **복구**하고 **피해 0**을 검증하는 방어 시스템입니다.

```
감시 → 신호 4가지 → 위험 점수 → 경보(80점↑) → 범인 찾기 → 차단 → 복원 → 검증
```

모든 기능은 `main.py` 하나로 실행합니다.

## 준비

```bash
pip install -r requirements.txt
```

### Sysmon (차단에 필요)

범인 프로세스는 Sysmon 기록으로 찾습니다. **Sysmon이 없으면 탐지·경보는 되지만 차단과 자동 복원은 일어나지 않습니다.**

1. [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)을 내려받아 압축을 풉니다.
2. **관리자** 터미널에서 설치 + 기록 규칙 적용:
   ```bash
   python main.py sysmon --exe <압축 푼 폴더>\Sysmon64.exe
   ```
   이미 Sysmon이 설치된 PC라면 `--exe` 없이 `python main.py sysmon` (규칙만 갱신).
3. 확인: **관리자** 터미널에서 `python main.py check` — 1~5단계가 모두 정상으로 나오면 됩니다.

기록 규칙은 `test_files` 안의 파일 생성·덮어쓰기(이벤트 11)와 삭제(이벤트 26)만 남깁니다.
규칙은 `ransomguard/sysmon_setup.py` 안에 있고, 적용할 때만 임시 파일로 만들었다가 바로 지웁니다
(`python main.py sysmon --show`로 내용 확인).
Sysmon 기록은 관리자만 읽을 수 있으므로 `python main.py run`도 **관리자 터미널**에서 실행합니다.

## 사용법

| 명령 | 하는 일 |
|---|---|
| `python main.py run` | 방어 시작 (백업 → 감시 → 경보 시 차단·복원·검증) |
| `python main.py run --dry-run` | 연습 모드: 죽이지 않고 "죽였을 대상"만 기록 |
| `python main.py setup` | 시험용 더미 파일 만들기 (`--count 1000` 가능) |
| `python main.py attack` | 가짜 랜섬웨어 (`test_files`만 망가뜨림, `--delay 0`은 최대 속도) |
| `python main.py backup` | 수동 백업 |
| `python main.py recover` | 수동 복원 + 검증 (`--files 이름 ...`으로 선택 복원) |
| `python main.py verify` | 피해 0 검증만 |
| `python main.py blocklist` | 차단 목록 보기 (`--unblock 번호`로 오탐 해제) |
| `python main.py sysmon` | Sysmon에 기록 규칙 적용 / 설치 (관리자 터미널) |
| `python main.py check` | 범인 찾기(Sysmon)가 동작하는지 점검 (관리자 터미널) |

명령별 옵션은 `python main.py <명령> --help`.
오류가 나면 한 줄로 원인을 보여 줍니다. 자세한 내역(traceback)이 필요하면 명령에 `--debug`를 붙이세요.
`python main.py run --quiet`은 파일 하나하나의 변화(흐린 줄)를 화면과 log.jsonl에서 뺍니다.

## 시험 순서

관리자 터미널 1:
```bash
python main.py setup
python main.py run
```
**`[감시 시작]`이 뜬 것을 확인한 뒤** 터미널 2:
```bash
python main.py attack
```
순서가 중요합니다. 방어 시스템은 켜질 때 백업부터 뜨는데, 그보다 먼저 공격이 시작되면
이미 망가진 상태를 보게 됩니다. (이때 백업은 거부되고 이전 백업이 유지됩니다)
`[경고] 관리자 권한이 아닙니다`가 보이면 차단이 되지 않으니 관리자 터미널에서 다시 켜세요.
`log.jsonl`에 `alert` → `block` → `recover_done` → `verify(risk_score 0)` 순서로 찍히면 성공입니다.
차단되면 터미널 2의 공격기가 중간에 종료되고, "끝까지 실행됨"이 나오면 막지 못한 것입니다.
## PR 제목 형식

```text
<타입>(<범위>): <주요 작업 내용 요약>
```

* **타입:** `feat`(기능 추가), `fix`(버그 수정), `refactor`(구조 개선), `tune`(임계값·가중치 조정), `docs`(문서), `chore`(설정·패키지)
* **예시:**
  * `feat(blocker): Sysmon 이벤트 기반 공격 프로세스 강제 종료 구현`
  * `tune(signals): 엔트로피 변화량 임계값 +1.2로 조정`
  * `fix(detector): watchdog 이벤트 버퍼링 지연 0.01초로 단축`
  * 
## 폴더 구성

```
main.py                 실행 파일 (유일한 입구)
config.json             설정값 (임계값, 가중치 등)
ransomguard/            부품 — 구성 설명은 ransomguard/__init__.py
  detector.py signals.py culprit.py      1. 탐지 (sysmon_setup.py: Sysmon 기록 규칙)
  blocker.py                             2. 차단
  backup.py recover.py verify.py         3. 복구
  config.py logger.py                    공통
  testing/                               시험용 (더미 파일, 가짜 공격기)

자동으로 생기는 것 (git에 안 올라감)
  test_files/            보호 대상 폴더
  backup_vault/          백업 (snapshot/, manifest.json, quarantine/)
  log.jsonl              모든 기록 (대시보드가 읽음)
  blocked_processes.json 차단 목록
```

## 안전 원칙

- 읽고 쓰는 곳은 `test_files/`와 `backup_vault/`뿐입니다. 다른 경로는 건드리지 않습니다.
- 보호 폴더가 이미 공격받은 흔적(미끼 파일 변경, `.locked` 등)이 있으면 백업을 거부해 이전 백업을 지킵니다.
- 복구는 파일을 복사·이동할 뿐 지우지 않습니다. 백업에 없던 파일은 `backup_vault/quarantine/`으로 옮깁니다.
- Windows 핵심 프로세스, 방어 시스템 자신, `main.py`는 차단하지 않습니다.
