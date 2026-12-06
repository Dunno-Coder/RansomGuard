# RansomGuard

RansomGuard는 프로젝트의 `test_files/`를 감시하는 Windows용 랜섬웨어 탐지·차단·복구 도구입니다. 파일 변경 급증, 확장자 일괄 변경, 엔트로피 급증, 미끼 파일 변경으로 위험 점수를 계산합니다. 점수가 **60점 이상**이면 Windows 보안 로그의 파일 접근 감사 이벤트 4663을 파일 변경 경로와 대조해 프로세스를 식별합니다. 차단에 성공하면 백업을 복원하고 SHA-256으로 무결성을 검증합니다. [Microsoft의 이벤트 4663 문서](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)

## 탐지와 복구

- 전체 파일의 엔트로피와 앞 4KB 헤더의 엔트로피를 각각 분석합니다. 미끼 파일 변경은 기본 가중치에서 한 건으로 60점에 도달합니다.
- 감사 로그 조회와 대응은 백그라운드에서 처리합니다. 대응 시 프로세스를 일시 중지하고 실행 정보를 확보한 뒤 차단합니다.
- Windows ACL로 백업 보관소를 보호합니다. 로그의 SHA-256 해시 체인은 `verify-log`로 점검할 수 있습니다.

## 설치 및 실행

Windows의 로컬 NTFS 폴더에 프로젝트를 두고, 프로젝트 루트에서 의존성을 설치합니다.

```powershell
python -m pip install -r requirements.txt
```

시험용 파일이 필요하면 `python main.py setup`으로 만듭니다. 이 명령은 기존 `test_files/`와 그 안의 파일을 지우고 새로 만듭니다.

관리자 권한 PowerShell 또는 명령 프롬프트에서 아래 명령을 순서대로 실행합니다.

```powershell
python main.py audit-setup
python main.py run
```

`audit-setup`은 Windows 파일 시스템의 성공 감사를 켜고 `test_files/`에 쓰기·삭제 감사 규칙을 설정합니다. 이어서 임시 파일의 이벤트 4663을 확인합니다. `setup`으로 보호 폴더를 새로 만들었다면 `audit-setup`을 다시 실행하세요.

`run`은 시작 시 백업을 만들고 감시를 시작합니다. `Ctrl+C`로 종료합니다. 이벤트 4663을 읽을 수 없거나 프로세스가 이미 종료된 경우에는 경보와 원인을 기록하며, 자동 차단과 복원은 보류합니다. 수동 복원은 문제의 프로세스가 멈춘 뒤 `python main.py recover`로 실행할 수 있습니다.

## 호스트로 로그 전송

VirtualBox의 공유 폴더 이름이 `RG_LOGS`이면 게스트의 관리자 터미널에서 실행합니다.

```powershell
python main.py run --host-logs "\\VBoxSvr\RG_LOGS"
```

`log.jsonl`과 `blocked_processes.json`을 공유 폴더로 복사합니다. 호스트에서 대시보드를 실행할 때는 `RANSOMGUARD_LOG_DIR`에 호스트가 사용하는 공유 폴더 경로를 지정하세요.

## 관리 명령

| 명령 | 동작 |
| --- | --- |
| `python main.py check` | 관리자 터미널에서 임시 파일을 만들어 이벤트 4663을 확인하고 파일을 정리합니다. |
| `python main.py run --dry-run` | 차단 대상과 판단 근거를 기록하는 연습 모드로 실행합니다. |
| `python main.py backup` | 보호 폴더를 수동 백업하고 ACL로 백업 보관소를 잠급니다. |
| `python main.py vault-unlock` | 백업 보관소의 ACL 잠금을 해제합니다. |
| `python main.py verify-log` | 감사 로그의 해시 체인을 검증합니다. |
| `python main.py recover` | 백업에서 복원하고 무결성을 검증합니다. |
| `python main.py verify` | 현재 파일의 해시를 백업 당시 기록과 비교합니다. |
| `python main.py blocklist` | 차단 목록을 확인합니다. `--unblock 번호`로 항목을 해제합니다. |
| `python main.py run --help` | `--config`, `--window`, `--host-logs`, `--quiet` 등 실행 옵션을 확인합니다. |

경보 임계값은 설정 파일을 바꿔도 60점입니다. 기본 가중치에서 미끼 파일 변경 한 건은 60점입니다.

## 대시보드

```powershell
python -m streamlit run dashboard.py
```

대시보드는 `log.jsonl`에서 탐지·차단·복원 기록을 읽습니다. 위험 점수 그래프의 점선은 현재 경보 기준인 60점입니다.
