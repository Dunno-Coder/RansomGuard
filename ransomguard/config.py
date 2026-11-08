"""
config.py — 설정값과 설정 파일(config.json) 처리

탐지(detector)·차단(blocker)·복구(recover)가 모두 이 파일의 설정을 같이 쓴다.

다른 파일에서 쓰는 법:
  import config as cfg
  cfg.WINDOW_SECONDS        ← 쓸 때마다 이렇게 "cfg." 을 붙여서 읽는다

  from config import WINDOW_SECONDS  ← 이렇게 하면 안 된다!
  가져오는 순간의 값을 복사해 두기 때문에, 나중에 config.json 이나 명령줄로
  값을 바꿔도 그 파일에는 반영되지 않는다.
"""

import json
from pathlib import Path

from . import ui

# ---------------------------------------------------------------------------
# 경로
# ---------------------------------------------------------------------------
# 이 파일은 ransomguard/ 폴더 안에 있다. 경로의 기준은 그 한 단계 위(프로젝트 폴더)다.
BASE_DIR = Path(__file__).resolve().parent.parent
WATCH_DIR = BASE_DIR / "test_files"   # 감시 대상: 이 폴더 하나뿐
LOG_FILE = BASE_DIR / "log.jsonl"     # 대시보드 팀원과 약속한 로그 파일
# 백업 보관소: 감시 폴더(test_files) "바깥"에 둔다. 이유는 backup.py 맨 위 설명 참고.
BACKUP_DIR = BASE_DIR / "backup_vault"
SNAPSHOT_DIR = BACKUP_DIR / "snapshot"   # 마지막으로 성공한 백업본
MANIFEST_FILE = BACKUP_DIR / "manifest.json"   # 백업 당시 각 파일의 SHA-256 (verify.py 가 기준으로 씀)

# 미끼 파일: 이름순으로 맨 앞과 맨 뒤에 오게 한다 (랜섬웨어가 어느 방향으로 훑어도 일찍 걸리게).
# "!"는 모든 이름보다 앞, "힣"(한글 마지막 글자)은 한글 이름보다 뒤에 온다. ("zzz"는 한글보다 앞이라 안 됨)
# "~"로 시작하면 안 된다: 탐지 엔진이 "~"로 시작하는 파일을 워드 임시 파일로 보고 무시한다.
# 탐지(미끼 감시)와 더미 파일 생성(testing/setup_test_files.py)이 모두 이 값을 쓴다.
# 두 곳에 따로 적으면 한쪽만 고쳤을 때 미끼 감시가 조용히 망가지므로 여기 한 곳에만 둔다.
CANARY_NAMES = ["!000_가짜_고객명단.xlsx", "힣_가짜_급여대장.xlsx"]
CANARY_CONTENT = "이 파일은 미끼 파일입니다. 실제 고객 정보가 아닙니다.\n"

# ---------------------------------------------------------------------------
# 탐지 설정값 (기본값)
# ---------------------------------------------------------------------------
# 위험 점수가 이 값 이상이면 경보(alert)를 낸다.
ALERT_THRESHOLD = 80

# "최근"을 몇 초로 볼 것인가 (슬라이딩 윈도우 길이)
WINDOW_SECONDS = 10

# 변경 급증 신호의 기준: 윈도우 안에서 "서로 다른 파일"이 몇 개 바뀌었나
BURST_MIN_FILES = 5    # 이 개수 이하는 사람이 평소에 하는 작업 → 0점
BURST_MAX_FILES = 20   # 이 개수 이상이면 이 신호의 최고점

# 확장자 일괄 변경 신호의 기준: 윈도우 안에서 "같은 새 확장자"로 바뀐 파일 수
EXT_MIN_FILES = 2         # 2개 이하 → 0점 (사람도 가끔 하는 일)
EXT_MAX_FILES = 10        # 처음 보는 확장자: 10개면 최고점
KNOWN_EXT_MAX_FILES = 3   # 알려진 랜섬웨어 확장자: 3개만 돼도 최고점 (보너스)

# 알려진 랜섬웨어 확장자 목록. 이 목록은 "보너스"일 뿐이다.
# 목록에 없는 확장자라도 일괄로 바뀌면 점수를 받는다 (행위 기반의 핵심).
KNOWN_RANSOM_EXTS = {".locked", ".encrypted", ".crypt", ".enc"}

# 엔트로피 급증 신호의 기준
ENTROPY_SAMPLE_BYTES = 4096   # 파일 앞부분 4KB만 읽는다 (빠르게 판단하기 위해)
ENTROPY_MIN_BYTES = 512       # 이보다 작은 파일은 판단하지 않는다 (표본이 너무 적음)
# "급증" 판정은 고정된 선(예: 7.0)을 넘었는지가 아니라 "얼마나 올랐는가(변화량)"로 한다.
# 고정된 선만 보면 공격자가 피해 갈 수 있다:
#   - 암호문을 base64 글자로 바꿔 저장 → 쓸 수 있는 문자가 64개뿐이라 엔트로피가 6 근처에서 멈춤
#   - 파일 일부만 암호화(intermittent encryption) → 엔트로피가 중간값에서 멈춤
# 반대로 원래 6.9였던 파일이 7.1이 되는 사소한 변화는 선을 넘었다는 이유로 잡혀 버린다.
ENTROPY_DELTA = 1.2           # 기준선보다 이만큼 이상 오르면 급증으로 본다
                              # (처음엔 2.0 으로 했으나, 한글 문서(4.4) → base64 암호문(6.0)이
                              #  +1.6 에 그쳐 놓쳤다. 실측 후 1.2 로 낮춤)
ENTROPY_FLOOR = 5.5           # 그래도 결과가 이 값보다 낮으면 무작위 데이터로 보지 않는다
                              # (사람이 쓴 글은 대략 4~5, base64 암호문은 약 6, 암호문은 8에 가까움)
ENT_MIN_FILES = 1             # 급증한 파일이 1개 이하 → 0점
ENT_MAX_FILES = 5             # 5개면 최고점

# 랜섬노트 감지 기준 (점수 없음, 증거 기록용)
NOTE_EXTS = {".txt", ".html", ".htm", ".hta"}   # 노트로 자주 쓰이는 형식
NOTE_MAX_BYTES = 64 * 1024                      # 노트는 보통 작다. 큰 파일은 안 읽는다
NOTE_NAME_KEYWORDS = ["readme", "read_me", "decrypt", "restore", "recover",
                      "ransom", "how_to", "복구", "복호화"]
NOTE_CONTENT_KEYWORDS = ["bitcoin", "btc", "wallet", "decrypt", "encrypted",
                         "payment", "ransom", "비트코인", "암호화", "복호화", "복구"]
NOTE_MIN_CONTENT_HITS = 2   # 내용 키워드가 2개 이상 나와야 의심 (단어 하나는 우연일 수 있음)

# 신호별 가중치(최고점). 모든 신호를 더한 뒤 100으로 자른다.
# 공격자가 쉽게 피할 수 있는 신호(확장자)는 낮게, 피할 수 없는 신호(엔트로피)는
# 높게 준다. 어떤 신호도 혼자서는 임계값(80)에 닿지 못한다 (미끼 파일 포함).
WEIGHTS = {
    "burst": 30,   # 변경 급증
    "ext": 20,     # 확장자 일괄 변경
    # 엔트로피 급증: 공격자가 피할 수 없는 흔적 → 가장 높게.
    # 변경 급증(30)과 합치면 정확히 80 → 확장자를 안 바꾸는 랜섬웨어도
    # 공격 "도중에" 경보가 뜬다. 엔트로피 혼자서는(50) 여전히 경보가 안 뜬다.
    "entropy": 50,
    # 미끼 파일 변경: 정상이라면 아무도 건드리지 않는 파일 → 거의 확실한 신호.
    # 그래도 혼자서는(60) 경보를 내지 않는다. 동기화 프로그램이나 직원의 실수로
    # 건드려질 수도 있기 때문. 다른 신호가 조금만 붙어도 바로 80을 넘는다.
    "canary": 60,
    #
    # 랜섬노트는 점수에 넣지 않는다. 공격이 끝난 뒤 1개만 남길 수 있어서
    # 실시간 차단(kill) 판단에는 쓸 수 없기 때문. 대신 증거로만 기록한다.
}

# 범인 프로세스 찾기(culprit.py, Sysmon 기반) 설정은 culprit.py 안의 기본값을 쓴다.
#   SYSMON_POLL_SECONDS / SYSMON_LOOKBACK_SECONDS / SYSMON_MAX_RECORDS
#   바꾸고 싶으면 여기에 같은 이름으로 적으면 culprit.py 가 그 값을 쓴다.

# watchdog 이 이벤트를 모아서 넘겨주기 전에 기다리는 시간(초).
# watchdog 7.x(Windows)는 "새 이벤트가 이 시간 동안 안 들어올 때까지" 계속 모았다가
# 한꺼번에 넘긴다. 기본값 1.0초로 두면 파일이 계속 바뀌는 동안(=공격 중) 이벤트가
# 탐지 엔진에 늦게 도착한다. 실측: 기본값 평균 2.4초 지연 → 0.01초로 줄이면 0.02초.
OBSERVER_TIMEOUT = 0.01

# 파일 이벤트 하나하나(monitor)를 화면과 로그에 남길지.
# 파일 1000개 실험에서는 수천 줄이 쌓이므로 --quiet 로 끌 수 있다.
LOG_MONITOR = True

# ---------------------------------------------------------------------------
# 차단(blocker.py) 설정
# ---------------------------------------------------------------------------
# 차단한 프로그램 목록 (재실행 방지에 쓴다). 프로그램을 껐다 켜도 유지되도록 파일에 둔다.
BLOCKLIST_FILE = BASE_DIR / "blocked_processes.json"

# True 면 "죽였을 프로세스"를 기록만 하고 실제로는 죽이지 않는다 (오탐 확인용 연습 모드).
BLOCK_DRY_RUN = False

# 재실행 감시 주기(초). 짧을수록 빨리 잡지만 CPU 를 더 쓴다.
# 새로 생긴 프로세스만 검사하므로 0.2초여도 부담이 작다.
GUARD_INTERVAL = 0.2

# 절대 죽이지 않을 프로세스 이름. 이걸 죽이면 Windows 가 멈추거나(csrss 등)
# 사용자의 바탕화면이 사라진다(explorer). 오탐 하나로 시스템이 망가지는 것을 막는 안전장치.
PROTECTED_PROCESS_NAMES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "fontdrvhost.exe",
    "dwm.exe", "explorer.exe", "msmpeng.exe", "securityhealthservice.exe",
}

# 차단 목록(재실행 방지)에 절대 올리지 않을 스크립트.
# main.py 는 방어 시작·복원·검증을 모두 실행하는 입구다. 이게 차단 목록에 오르면
# 이후 방어 시스템 자신을 켤 수 없게 된다.
NEVER_BLOCKLIST = {BASE_DIR / "main.py"}

# 스크립트를 실행해 주는 "통역 프로그램". 범인이 python.exe 라고 python.exe 자체를
# 막으면 탐지 엔진(이것도 python)까지 막힌다. 그래서 이 프로그램들은 "무엇을 실행했나"
# (명령줄에 적힌 스크립트 파일)로 범인을 구분한다.
INTERPRETERS = {
    "python.exe", "pythonw.exe", "py.exe", "powershell.exe", "pwsh.exe", "cmd.exe",
    "wscript.exe", "cscript.exe", "node.exe", "mshta.exe",
}


# ---------------------------------------------------------------------------
# 설정 파일(config.json)로 설정 바꾸기
# ---------------------------------------------------------------------------
# 위에 적힌 값은 "기본값"이다. 실행할 때 아래 순서로 덮어쓴다 (뒤에 올수록 우선).
#   1) 코드의 기본값  →  2) config.json  →  3) 명령줄 옵션(--threshold 등)
# Suricata 같은 실제 탐지 시스템도 세부 설정은 파일에, 자주 바꾸는 것만 명령줄에 둔다.
#
# 감시 폴더(WATCH_DIR)는 일부러 여기에 넣지 않았다.
# "모든 작업은 test_files/ 안에서만"이라는 안전 원칙을 설정으로 바꿀 수 없게 하기 위함.

DEFAULT_CONFIG = BASE_DIR / "config.json"

# config.json 의 이름 → 이 파일의 설정 변수 이름
CONFIG_KEYS = {
    "alert_threshold": "ALERT_THRESHOLD",
    "window_seconds": "WINDOW_SECONDS",
    "burst_min_files": "BURST_MIN_FILES",
    "burst_max_files": "BURST_MAX_FILES",
    "ext_min_files": "EXT_MIN_FILES",
    "ext_max_files": "EXT_MAX_FILES",
    "known_ext_max_files": "KNOWN_EXT_MAX_FILES",
    "known_ransom_exts": "KNOWN_RANSOM_EXTS",
    "entropy_sample_bytes": "ENTROPY_SAMPLE_BYTES",
    "entropy_min_bytes": "ENTROPY_MIN_BYTES",
    "entropy_delta": "ENTROPY_DELTA",
    "entropy_floor": "ENTROPY_FLOOR",
    "ent_min_files": "ENT_MIN_FILES",
    "ent_max_files": "ENT_MAX_FILES",
    "log_monitor": "LOG_MONITOR",
    "block_dry_run": "BLOCK_DRY_RUN",
}


def apply_config(path):
    """
    설정 파일을 읽어 위의 설정 변수들을 덮어쓴다.

    왜 모르는 이름에 경고를 하나?
      "threshhold": 70 처럼 오타를 내면, 경고가 없을 때는 조용히 무시되고
      기본값 80으로 실험하게 된다. 측정 결과가 엉뚱해져도 원인을 찾기 어렵다.
    """
    with open(path, encoding="utf-8") as f:
        data = json.load(f)

    for key, value in data.items():
        if key == "weights":
            for signal, weight in value.items():
                if signal in WEIGHTS:
                    WEIGHTS[signal] = weight
                else:
                    ui.warn(f"설정 파일: weights 에 모르는 신호 '{signal}' (무시함)")
        elif key in CONFIG_KEYS:
            var = CONFIG_KEYS[key]
            # 확장자 목록은 JSON 에선 리스트([...])지만, 코드에선 집합(set)으로 쓴다
            if isinstance(globals()[var], set):
                value = {v.lower() for v in value}
            globals()[var] = value
        else:
            ui.warn(f"설정 파일: 모르는 설정 이름 '{key}' (무시함, 오타인지 확인하세요)")


def current_settings():
    """지금 적용된 설정을 모아서 돌려준다. 시작할 때 로그에 남겨 실험 조건을 기록한다."""
    settings = {key: globals()[var] for key, var in CONFIG_KEYS.items()}
    settings["known_ransom_exts"] = sorted(settings["known_ransom_exts"])
    settings["weights"] = dict(WEIGHTS)
    return settings
