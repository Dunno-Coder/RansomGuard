"""
detector.py — 랜섬웨어 행위 기반 탐지 엔진

지금까지 만든 것:
  1단계: ./test_files/ 폴더 감시 → 파일 이벤트 출력·기록
  2단계: "변경 급증" 신호 + 위험 점수 합산 뼈대
  3단계: "확장자 일괄 변경" 신호
  4단계: "엔트로피 급증" 신호
  5단계: 랜섬노트 감지 (점수 없이 증거로만 기록)
  6단계: "미끼 파일 변경" 신호                     ← 지금

다음: 차단(blocker.py), 복구(recover.py)
"""

import argparse
import json
import math
import time
from collections import Counter, deque
from datetime import datetime
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

# 미끼 파일 이름은 더미 파일을 만드는 쪽과 반드시 같아야 한다.
# 두 곳에 따로 적으면 한쪽만 고쳤을 때 미끼 감시가 조용히 망가지므로, 한 곳에서 가져온다.
from setup_test_files import CANARY_NAME

# ---------------------------------------------------------------------------
# 설정값
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
WATCH_DIR = BASE_DIR / "test_files"   # 감시 대상: 이 폴더 하나뿐
LOG_FILE = BASE_DIR / "log.jsonl"     # 대시보드 팀원과 약속한 로그 파일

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
ENTROPY_HIGH = 7.0            # 이 값 이상이면 "무작위에 가까운 내용"으로 본다 (최대 8)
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

# 파일 이벤트 하나하나(monitor)를 화면과 로그에 남길지.
# 파일 1000개 실험에서는 수천 줄이 쌓이므로 --quiet 로 끌 수 있다.
LOG_MONITOR = True


# ---------------------------------------------------------------------------
# 설정 파일(config.json)·명령줄로 설정 바꾸기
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
    "entropy_high": "ENTROPY_HIGH",
    "ent_min_files": "ENT_MIN_FILES",
    "ent_max_files": "ENT_MAX_FILES",
    "log_monitor": "LOG_MONITOR",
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
                    print(f"⚠️  설정 경고: weights 에 모르는 신호 '{signal}' (무시함)")
        elif key in CONFIG_KEYS:
            var = CONFIG_KEYS[key]
            # 확장자 목록은 JSON 에선 리스트([...])지만, 코드에선 집합(set)으로 쓴다
            if isinstance(globals()[var], set):
                value = {v.lower() for v in value}
            globals()[var] = value
        else:
            print(f"⚠️  설정 경고: 모르는 설정 이름 '{key}' (무시함, 오타인지 확인하세요)")


def current_settings():
    """지금 적용된 설정을 모아서 돌려준다. 시작할 때 로그에 남겨 실험 조건을 기록한다."""
    settings = {key: globals()[var] for key, var in CONFIG_KEYS.items()}
    settings["known_ransom_exts"] = sorted(settings["known_ransom_exts"])
    settings["weights"] = dict(WEIGHTS)
    return settings


# ---------------------------------------------------------------------------
# 로그 기록
# ---------------------------------------------------------------------------
def log_event(event, file="", risk_score=0, reason="", **extra):
    """
    약속된 형식으로 로그 한 줄을 남긴다.

    JSON Lines(.jsonl)란? 한 줄에 JSON 객체 하나씩 적는 형식.
    - 파일 끝에 한 줄씩 "덧붙이기"만 하면 되므로, 탐지 엔진이 계속 쓰는 동안
      대시보드가 동시에 읽어도 깨질 위험이 적다.
    - 일반 JSON 배열([...])이면 매번 파일 전체를 다시 써야 해서 불리하다.

    **extra 는 block 이벤트의 "process", recover 이벤트의 "restored" 처럼
    이벤트마다 추가로 필요한 필드를 넣기 위한 자리다.
    """
    record = {
        "time": datetime.now().isoformat(timespec="seconds"),  # ISO8601 형식
        "event": event,
        "file": file,
        "risk_score": risk_score,
        "reason": reason,
        **extra,
    }
    # ensure_ascii=False: 한글 파일명이 \uXXXX 로 깨지지 않고 그대로 저장됨
    with LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


# ---------------------------------------------------------------------------
# 행위 신호 계산
# ---------------------------------------------------------------------------
def burst_score(distinct_files):
    """
    변경 급증 신호의 점수를 계산한다.

    BURST_MIN_FILES 이하 → 0점, BURST_MAX_FILES 이상 → 최고점,
    그 사이는 개수에 비례해서 점수가 오른다(선형).

    왜 "켜짐/꺼짐"이 아니라 비례 점수인가?
      6개 바뀐 것과 19개 바뀐 것은 위험도가 다르다. 단계적으로 올려야
      "의심 → 확신"으로 넘어가는 과정이 로그와 대시보드에 드러난다.
    """
    if distinct_files <= BURST_MIN_FILES:
        return 0
    ratio = (distinct_files - BURST_MIN_FILES) / (BURST_MAX_FILES - BURST_MIN_FILES)
    return round(WEIGHTS["burst"] * min(ratio, 1.0))


def is_temp(name):
    """
    워드·엑셀 같은 프로그램이 저장할 때 잠깐 만드는 임시 파일인가?
    (예: ~$보고서.docx, ~WRL0001.tmp) — 이런 파일의 이름 변경은 정상 동작이므로
    확장자 신호에서 뺀다. 오탐을 줄이기 위한 장치다.
    """
    return name.startswith("~") or name.lower().endswith(".tmp")


def ext_score(ext_changes):
    """
    확장자 일괄 변경 신호의 점수를 계산한다.
    ext_changes: (시각, 원래 파일명, 새 확장자) 기록들

    반환값: (점수, 가장 많이 붙은 확장자, 그 파일 수)
    """
    # 새 확장자별로 "서로 다른 원본 파일" 묶음을 만든다.
    # 예: {".locked": {"메모.txt", "견적서_A사.txt"}, ".md": {"업무보고.txt"}}
    groups = {}
    for _, original, new_ext in ext_changes:
        groups.setdefault(new_ext, set()).add(original)
    if not groups:
        return 0, None, 0

    # 가장 많은 파일이 바뀐 확장자 하나만 본다.
    # 랜섬웨어는 모든 파일에 "같은 꼬리표"를 붙이기 때문 — 이게 '일괄'의 의미.
    # 제각각 다른 확장자로 바뀐 건(사람의 평범한 작업) 점수가 쌓이지 않는다.
    top_ext, files = max(groups.items(), key=lambda kv: len(kv[1]))
    n = len(files)

    if n <= EXT_MIN_FILES:
        return 0, top_ext, n
    max_files = KNOWN_EXT_MAX_FILES if top_ext in KNOWN_RANSOM_EXTS else EXT_MAX_FILES
    ratio = (n - EXT_MIN_FILES) / (max_files - EXT_MIN_FILES)
    return round(WEIGHTS["ext"] * min(ratio, 1.0)), top_ext, n


def shannon_entropy(data):
    """
    섀넌 엔트로피: 데이터가 얼마나 "예측하기 어려운지"를 0~8 사이 숫자로 나타낸다.
    (1바이트는 256가지 값 → 모든 값이 고르게 나오면 최대 log2(256) = 8)

    - 사람이 쓴 글: 자주 쓰는 글자가 정해져 있어 예측이 쉽다 → 대략 4~5
    - 암호화·무작위 데이터: 모든 바이트가 고르게 나온다 → 8에 가까움

    계산: 각 바이트 값이 나온 비율 p 에 대해 -Σ p·log2(p)
    """
    if not data:
        return 0.0
    # Counter 는 각 바이트 값이 몇 번 나왔는지 세어 준다.
    # 파이썬 for 문으로 한 바이트씩 세는 것보다 훨씬 빠르다 (파일 1000개 기준선 측정 시 중요).
    counts = Counter(data).values()
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts)


def file_entropy(path):
    """
    파일 앞부분을 읽어 엔트로피를 잰다. 판단할 수 없으면 None.

    왜 앞부분만? 암호화는 파일 전체를 바꾸므로 앞 4KB만 봐도 충분하고,
    큰 파일을 통째로 읽으면 탐지가 느려진다.
    """
    try:
        with open(path, "rb") as f:
            data = f.read(ENTROPY_SAMPLE_BYTES)
    except OSError:
        # 다른 프로그램이 쓰는 중이라 잠겨 있거나, 그새 지워진 경우
        return None
    if len(data) < ENTROPY_MIN_BYTES:
        return None
    return shannon_entropy(data)


def entropy_score(jumps):
    """엔트로피가 급증한 "서로 다른 파일 수"로 점수를 매긴다."""
    n = len({original for _, original in jumps})
    if n <= ENT_MIN_FILES:
        return 0, n
    ratio = (n - ENT_MIN_FILES) / (ENT_MAX_FILES - ENT_MIN_FILES)
    return round(WEIGHTS["entropy"] * min(ratio, 1.0)), n


def find_note_evidence(path):
    """
    새로 생긴 파일이 랜섬노트처럼 보이는지 확인한다.
    반환값: (이름에서 찾은 키워드 목록, 내용에서 찾은 키워드 목록) — 해당 없으면 None

    왜 이름과 내용을 둘 다 보나?
      이름은 공격자가 아무렇게나 지을 수 있지만, 내용은 피해자가 읽고 돈을
      보내야 하므로 "암호화·비트코인·복구" 같은 단어를 피하기 어렵다.
    """
    p = Path(path)
    if p.suffix.lower() not in NOTE_EXTS:
        return None
    try:
        if p.stat().st_size > NOTE_MAX_BYTES:
            return None
        text = p.read_bytes().decode("utf-8", errors="ignore").lower()
    except OSError:
        return None
    name = p.name.lower()
    name_hits = [k for k in NOTE_NAME_KEYWORDS if k in name]
    content_hits = [k for k in NOTE_CONTENT_KEYWORDS if k in text]
    if name_hits or len(content_hits) >= NOTE_MIN_CONTENT_HITS:
        return name_hits, content_hits
    return None


def prune(records, now):
    """기록장에서 윈도우(WINDOW_SECONDS)보다 오래된 기록을 앞에서부터 버린다."""
    while records and now - records[0][0] > WINDOW_SECONDS:
        records.popleft()


def total_risk(signals):
    """신호별 점수를 모두 더하고, 100을 넘지 않게 자른다."""
    return min(100, sum(signals.values()))


# ---------------------------------------------------------------------------
# 파일 이벤트 처리기
# ---------------------------------------------------------------------------
class RansomEventHandler(FileSystemEventHandler):
    """
    watchdog 이 "파일에 무슨 일이 생겼다"고 알려줄 때 호출되는 함수 모음.

    watchdog 동작 방식:
      운영체제(Windows)는 폴더 변화가 생기면 알림을 보내준다.
      watchdog 은 그 알림을 받아 아래 on_xxx 함수를 자동으로 불러준다.
      → 우리가 1초마다 폴더를 뒤지는 방식(폴링)보다 빠르고 가볍다.
    """

    def __init__(self):
        super().__init__()
        # 최근 이벤트 기록장: (시각, 파일명) 을 순서대로 쌓는다.
        # deque 는 앞에서 빼고 뒤에 넣는 게 빠른 목록이다.
        # → 오래된 기록을 앞에서부터 버리는 슬라이딩 윈도우에 딱 맞다.
        self.recent = deque()
        # 확장자 변경 기록장: (시각, 원래 파일명, 새 확장자)
        self.ext_changes = deque()
        # 엔트로피 급증 기록장: (시각, 원래 파일명)
        self.entropy_jumps = deque()
        # 기준선(baseline): 감시 시작 시점의 파일별 엔트로피.
        # "높은가"가 아니라 "평소보다 급격히 높아졌는가"를 보기 위해 필요하다.
        self.baseline = {}
        # 감시 시작 때 이미 있던 파일들. 랜섬노트는 "새로 생긴" 파일만 검사한다.
        self.initial_files = set()
        for p in WATCH_DIR.rglob("*"):
            if p.is_file():
                self.initial_files.add(p.name)
                e = file_entropy(p)
                if e is not None:
                    self.baseline[p.name] = e
        # 이미 기록한 랜섬노트 (같은 노트를 여러 번 기록하지 않게)
        self.notes_found = set()
        # 미끼 파일이 건드려진 기록장: (시각, 무슨 일이 있었나)
        self.canary_hits = deque()
        self.last_score = 0     # 직전 위험 점수 (점수가 바뀔 때만 기록하려고)
        self.alerted = False    # 이미 경보를 냈는지 (같은 공격에 경보를 반복하지 않게)

    def on_created(self, event):
        if not event.is_directory:
            self._check_new_copy(Path(event.src_path).name)
        self._report("생성", event.src_path, event.is_directory)

    def on_modified(self, event):
        self._report("수정", event.src_path, event.is_directory)

    def on_deleted(self, event):
        self._report("삭제", event.src_path, event.is_directory)

    def on_moved(self, event):
        # "이름 변경"도 운영체제 입장에선 '이동(moved)'이다.
        # 랜섬웨어의 확장자 변경(.txt → .locked)이 바로 여기로 들어온다.
        if event.is_directory:
            return
        src = Path(event.src_path).name
        dest = Path(event.dest_path).name
        if LOG_MONITOR:
            print(f"[이름변경] {src} → {dest}")
            log_event("monitor", file=dest, reason=f"이름 변경: {src} → {dest}")

        # 확장자 변경 방식 (가): 이름 바꾸기. 바뀌기 전후의 확장자를 비교한다.
        # Path("메모.txt.locked").suffix → ".locked" (마지막 점 뒤만 본다)
        old_ext = Path(src).suffix.lower()
        new_ext = Path(dest).suffix.lower()
        if old_ext != new_ext and not (is_temp(src) or is_temp(dest)):
            self.ext_changes.append((time.time(), src, new_ext))

        # 이름이 바뀐 파일의 내용도 확인한다 (기준선은 원래 이름으로 찾는다)
        self._check_entropy(event.dest_path, original=src)
        self._check_canary(src, f"이름 변경 → {dest}")

        # 바뀌기 전 이름으로 센다. 원래 있던 파일 하나가 공격당한 것이므로,
        # 수정 후 이름 변경을 당해도 같은 파일로 한 번만 세어진다.
        self._analyze(src)

    def _check_entropy(self, path, original=None):
        """
        파일 내용의 엔트로피가 "낮음 → 높음"으로 뛰었는지 확인한다.

        왜 기준선과 비교하나?
          zip·jpg 같은 압축 파일은 원래부터 엔트로피가 높다. "높은 파일"을 모두
          잡으면 사진 폴더만 열어도 오탐이 난다. 원래 낮던 파일이 갑자기 높아진
          경우만 세면 이런 오탐을 피할 수 있다.
        """
        name = Path(path).name
        if is_temp(name):
            return
        # 기준선 찾기: 같은 이름 → 없으면 원래 이름(이름 변경) →
        # 없으면 마지막 확장자를 뗀 이름("메모.txt.locked" → "메모.txt")
        original = original or name
        before = self.baseline.get(original)
        if before is None:
            original = Path(name).stem
            before = self.baseline.get(original)
        after = file_entropy(path)
        if after is None:
            return
        if before is None:
            # 비교할 기준이 없는 새 파일(다운로드한 zip 등)은 세지 않는다.
            # 대신 기준선에 등록해서 다음 변경부터 비교한다.
            self.baseline[name] = after
            return
        if before < ENTROPY_HIGH <= after:
            # 같은 파일에 수정 이벤트가 여러 번 와도 화면에는 한 번만 알린다
            if original not in {o for _, o in self.entropy_jumps}:
                print(f"  ↳ 엔트로피 급증: {original} {before:.1f} → {after:.1f}")
            self.entropy_jumps.append((time.time(), original))
        elif after < ENTROPY_HIGH:
            # 정상적인 수정이면 기준선을 새 값으로 갱신한다
            self.baseline[original] = after

    def _check_new_copy(self, name):
        """
        확장자 변경 방식 (나): 새로 쓰고 원본 지우기.
        "메모.txt.locked" 가 새로 생겼을 때, 마지막 확장자를 떼어 본 이름
        "메모.txt" 의 원본이 폴더에 있으면 확장자를 바꾼 사본으로 본다.

        한계: 원본을 "먼저" 지우고 사본을 쓰면 원본이 이미 없어서 놓친다.
        그 경우는 변경 급증·엔트로피 신호가 보완한다.
        """
        if is_temp(name):
            return
        original = Path(name).stem            # "메모.txt.locked" → "메모.txt"
        if Path(original).suffix and (WATCH_DIR / original).exists():
            self.ext_changes.append((time.time(), original, Path(name).suffix.lower()))

    def _report(self, kind, path, is_directory):
        # 폴더 자체의 변화는 무시한다. 우리가 보는 건 "파일"에 대한 행위다.
        # (Windows 는 파일이 바뀌면 그 폴더에도 '수정' 이벤트를 함께 보낸다)
        if is_directory:
            return
        name = Path(path).name
        if LOG_MONITOR:
            print(f"[{kind}] {name}")
            log_event("monitor", file=name, reason=f"파일 {kind}")
        if kind in ("생성", "수정"):
            self._check_entropy(path)
            self._check_ransom_note(path)
        if kind in ("수정", "삭제"):
            self._check_canary(name, kind)
        self._analyze(name)

    def _check_canary(self, name, what):
        """
        미끼 파일이 수정·삭제·이름 변경되었는지 확인한다.

        왜 미끼 파일을 쓰나?
          다른 신호는 "정상 작업과 얼마나 다른가"를 추정하지만, 미끼 파일은
          정상이라면 건드릴 이유가 아예 없다. 그래서 오탐이 거의 없는 신호다.
          랜섬웨어는 어떤 파일이 미끼인지 모르고 폴더 안의 파일을 닥치는 대로
          암호화하므로, 미끼를 피해 가기 어렵다.

        한계: 미끼 파일을 "읽기만" 하는 건 watchdog 이 알려주지 않는다.
              (내용을 바꾸는 랜섬웨어는 반드시 수정 이벤트를 남기므로 문제없다)
        """
        if name != CANARY_NAME:
            return
        first = not self.canary_hits
        self.canary_hits.append((time.time(), what))
        if first:
            reason = f"미끼 파일 {what} — 정상 작업에서는 건드리지 않는 파일"
            print(f"  🪤 {reason}")
            log_event("canary", file=name, risk_score=WEIGHTS["canary"], reason=reason)

    def _check_ransom_note(self, path):
        """
        새로 생긴 파일이 랜섬노트처럼 보이면 증거로 기록한다. 점수에는 넣지 않는다.

        왜 "생성"뿐 아니라 "수정"에서도 보나?
          파일이 막 생긴 순간에는 아직 내용이 비어 있을 수 있다. 내용이 써진
          직후의 "수정" 이벤트에서 다시 확인해야 내용 키워드를 찾을 수 있다.
        """
        name = Path(path).name
        if name in self.initial_files or name in self.notes_found:
            return
        evidence = find_note_evidence(path)
        if evidence is None:
            return
        self.notes_found.add(name)
        name_hits, content_hits = evidence
        reason = (f"랜섬노트 의심 파일 발견 (이름 키워드: {name_hits or '없음'}, "
                  f"내용 키워드: {content_hits or '없음'}) — 증거 기록, 점수 미반영")
        print(f"  📝 {reason}")
        # risk_score 는 지금 점수를 그대로 적는다 (노트가 점수를 올리지는 않는다)
        log_event("detect", file=name, risk_score=self.last_score, reason=reason)

    def _analyze(self, name):
        """이벤트 하나가 들어올 때마다 신호를 다시 계산하고 점수를 매긴다."""
        now = time.time()
        self.recent.append((now, name))

        # 윈도우 밖으로 밀려난(WINDOW_SECONDS 보다 오래된) 기록은 버린다.
        prune(self.recent, now)
        prune(self.ext_changes, now)
        prune(self.entropy_jumps, now)
        prune(self.canary_hits, now)

        # 이벤트 "개수"가 아니라 "서로 다른 파일 수"를 센다.
        # Windows 는 파일 하나를 저장할 때도 생성·수정 이벤트를 여러 번 보내므로,
        # 이벤트 개수로 세면 실제보다 부풀려진다. set 은 중복을 자동으로 없앤다.
        distinct = len({fname for _, fname in self.recent})
        ext_points, top_ext, ext_files = ext_score(self.ext_changes)
        ent_points, ent_files = entropy_score(self.entropy_jumps)

        signals = {
            "burst": burst_score(distinct),
            "ext": ext_points,
            "entropy": ent_points,
            # 미끼 파일은 개수가 아니라 "건드려졌느냐"만 본다 → 윈도우 안에 있으면 최고점
            "canary": WEIGHTS["canary"] if self.canary_hits else 0,
        }
        score = total_risk(signals)

        # 점수가 바뀔 때만 detect 를 기록한다. 매 이벤트마다 쓰면 로그가 넘친다.
        if score != self.last_score and score > 0:
            # 판정 근거: 점수를 받은 신호만 골라 사람이 읽을 수 있게 적는다.
            parts = []
            if signals["burst"]:
                parts.append(f"최근 {WINDOW_SECONDS}초간 파일 {distinct}개 변경 (변경 급증 +{signals['burst']})")
            if signals["ext"]:
                parts.append(f"{ext_files}개 파일이 {top_ext} 로 일괄 변경 (확장자 +{signals['ext']})")
            if signals["entropy"]:
                parts.append(f"{ent_files}개 파일 내용이 무작위 데이터로 바뀜 (엔트로피 +{signals['entropy']})")
            if signals["canary"]:
                parts.append(f"미끼 파일 {CANARY_NAME} 변경 (미끼 +{signals['canary']})")
            reason = " / ".join(parts)
            print(f"  ↳ 위험 점수 {score} | {reason}")
            log_event("detect", file=name, risk_score=score, reason=reason)

        if score >= ALERT_THRESHOLD and not self.alerted:
            self.alerted = True
            print(f"  🚨 경보! 위험 점수 {score} (임계값 {ALERT_THRESHOLD})")
            log_event("alert", file=name, risk_score=score,
                      reason=f"위험 점수 {score} ≥ 임계값 {ALERT_THRESHOLD}")
        elif score < ALERT_THRESHOLD:
            # 점수가 다시 내려가면 다음 공격에 경보를 낼 수 있게 초기화
            self.alerted = False

        self.last_score = score


# ---------------------------------------------------------------------------
# 실행부
# ---------------------------------------------------------------------------
def parse_args():
    """명령줄 옵션. 실험할 때 자주 바꾸는 것만 둔다 (나머지는 config.json 에서)."""
    parser = argparse.ArgumentParser(description="랜섬웨어 행위 기반 탐지 엔진")
    parser.add_argument("--config", type=Path, default=None,
                        help="설정 파일 경로 (기본: config.json, 없으면 코드 기본값 사용)")
    parser.add_argument("--threshold", type=int, default=None,
                        help="경보 임계값 (기본 80)")
    parser.add_argument("--window", type=int, default=None,
                        help="최근 몇 초를 볼지 (기본 10)")
    parser.add_argument("--quiet", action="store_true",
                        help="파일 이벤트 하나하나(monitor)를 화면·로그에 남기지 않음")
    return parser.parse_args()


def main():
    global ALERT_THRESHOLD, WINDOW_SECONDS, LOG_MONITOR
    args = parse_args()

    # 1) 코드 기본값 → 2) 설정 파일
    if args.config is not None:
        if not args.config.exists():
            print(f"설정 파일이 없습니다: {args.config}")
            return
        config_used = args.config
    elif DEFAULT_CONFIG.exists():
        config_used = DEFAULT_CONFIG
    else:
        config_used = None
    if config_used:
        apply_config(config_used)

    # 3) 명령줄 옵션이 가장 우선
    if args.threshold is not None:
        ALERT_THRESHOLD = args.threshold
    if args.window is not None:
        WINDOW_SECONDS = args.window
    if args.quiet:
        LOG_MONITOR = False

    if not WATCH_DIR.exists():
        print(f"감시 폴더가 없습니다: {WATCH_DIR}")
        print("먼저 'python setup_test_files.py' 를 실행하세요.")
        return

    observer = Observer()
    # recursive=True: test_files 안의 하위 폴더까지 감시.
    # 감시 범위는 WATCH_DIR 하나로 고정 — 다른 폴더는 절대 보지 않는다.
    observer.schedule(RansomEventHandler(), str(WATCH_DIR), recursive=True)
    observer.start()

    config_name = config_used.name if config_used else "없음(코드 기본값)"
    print(f"[감시 시작] {WATCH_DIR}")
    print(f"설정 파일: {config_name}")
    print(f"윈도우 {WINDOW_SECONDS}초 / 경보 임계값 {ALERT_THRESHOLD}점 / 가중치 {WEIGHTS}")
    if not LOG_MONITOR:
        print("(--quiet: 파일 이벤트 하나하나는 표시하지 않음)")
    print("종료하려면 Ctrl+C 를 누르세요.\n")
    # 실제로 적용된 설정을 로그에 남긴다 → 나중에 log.jsonl 만 봐도 실험 조건을 알 수 있다
    log_event("monitor", reason=f"감시 시작 (설정 파일: {config_name})",
              settings=current_settings())

    try:
        # 감시는 observer 가 별도 스레드(동시에 도는 작업 흐름)에서 처리한다.
        # 메인 흐름은 프로그램이 꺼지지 않도록 그냥 기다리기만 한다.
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[감시 종료]")
    finally:
        observer.stop()
        observer.join()


if __name__ == "__main__":
    main()
