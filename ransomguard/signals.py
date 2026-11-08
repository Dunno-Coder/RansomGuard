"""
signals.py — 행위 신호 계산

"무슨 일이 일어났나"를 숫자로 바꾸는 함수들. 파일 감시나 기록은 하지 않고
계산만 한다. 그래서 감시 없이도 함수 하나씩 따로 시험해 볼 수 있다.

  변경 급증    burst_score()
  확장자 변경  ext_score(), is_temp()
  엔트로피     shannon_entropy(), file_entropy(), is_entropy_jump(), entropy_score()
  랜섬노트     find_note_evidence()   (점수 없음, 증거 기록용)
  공통         prune(), total_risk()
"""

import ctypes
import math
import os
from collections import Counter
from ctypes import wintypes
from pathlib import Path

from . import config as cfg


# ---------------------------------------------------------------------------
# 파일 읽기 (다른 프로그램을 방해하지 않게)
# ---------------------------------------------------------------------------
# Windows 는 파일을 열 때 "내가 열고 있는 동안 남이 무엇을 해도 되는지"를 정한다.
# 파이썬 open() 은 남의 읽기·쓰기는 허용하지만 삭제·이름 변경은 허용하지 않고 연다.
# 그래서 탐지 엔진이 엔트로피를 재는 짧은 순간에 다른 프로그램(워드 저장 등)의
# 이름 변경이 PermissionError 로 막혔다. 탐지 엔진은 읽기만 하므로, 삭제·이름 변경까지
# 모두 허용(FILE_SHARE_DELETE)해서 직접 연다.
_GENERIC_READ = 0x80000000
_FILE_SHARE_ALL = 0x1 | 0x2 | 0x4      # 읽기 | 쓰기 | 삭제·이름 변경
_OPEN_EXISTING = 3

if os.name == "nt":
    import msvcrt   # Windows 에만 있는 모듈 (Windows 파일 핸들 → 파이썬 파일로 바꿀 때 씀)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _CreateFileW = _kernel32.CreateFileW
    _CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                             wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    _CreateFileW.restype = wintypes.HANDLE
    _INVALID_HANDLE = wintypes.HANDLE(-1).value


def open_shared(path):
    """다른 프로그램의 쓰기·삭제·이름 변경을 막지 않고 파일을 읽기용으로 연다."""
    if os.name != "nt":
        return open(path, "rb")
    handle = _CreateFileW(str(path), _GENERIC_READ, _FILE_SHARE_ALL, None, _OPEN_EXISTING, 0, None)
    if handle == _INVALID_HANDLE:
        raise ctypes.WinError(ctypes.get_last_error())   # OSError 의 한 종류
    fd = msvcrt.open_osfhandle(handle, os.O_RDONLY)
    return os.fdopen(fd, "rb")


# ---------------------------------------------------------------------------
# 변경 급증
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
    if distinct_files <= cfg.BURST_MIN_FILES:
        return 0
    ratio = (distinct_files - cfg.BURST_MIN_FILES) / (cfg.BURST_MAX_FILES - cfg.BURST_MIN_FILES)
    return round(cfg.WEIGHTS["burst"] * min(ratio, 1.0))


# ---------------------------------------------------------------------------
# 확장자 일괄 변경
# ---------------------------------------------------------------------------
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

    if n <= cfg.EXT_MIN_FILES:
        return 0, top_ext, n
    max_files = cfg.KNOWN_EXT_MAX_FILES if top_ext in cfg.KNOWN_RANSOM_EXTS else cfg.EXT_MAX_FILES
    ratio = (n - cfg.EXT_MIN_FILES) / (max_files - cfg.EXT_MIN_FILES)
    return round(cfg.WEIGHTS["ext"] * min(ratio, 1.0)), top_ext, n


# ---------------------------------------------------------------------------
# 엔트로피 급증
# ---------------------------------------------------------------------------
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
        with open_shared(path) as f:
            data = f.read(cfg.ENTROPY_SAMPLE_BYTES)
    except OSError:
        # 다른 프로그램이 쓰는 중이라 잠겨 있거나, 그새 지워진 경우
        return None
    if len(data) < cfg.ENTROPY_MIN_BYTES:
        return None
    return shannon_entropy(data)


def is_entropy_jump(before, after):
    """
    기준선(before) 대비 지금 값(after)이 "급증"인가?
    - 변화량 조건: after - before ≥ ENTROPY_DELTA  (얼마나 올랐나)
    - 바닥 조건:   after ≥ ENTROPY_FLOOR           (결과가 무작위 데이터 수준인가)
    두 조건을 함께 보는 이유: 변화량만 보면 1.0 → 3.5 처럼 원래 아주 단순하던
    파일(같은 글자 반복 등)에 평범한 글을 써넣는 것도 급증으로 잡힌다.
    """
    return after - before >= cfg.ENTROPY_DELTA and after >= cfg.ENTROPY_FLOOR


def entropy_score(jumps):
    """엔트로피가 급증한 "서로 다른 파일 수"로 점수를 매긴다."""
    n = len({original for _, original in jumps})
    if n <= cfg.ENT_MIN_FILES:
        return 0, n
    ratio = (n - cfg.ENT_MIN_FILES) / (cfg.ENT_MAX_FILES - cfg.ENT_MIN_FILES)
    return round(cfg.WEIGHTS["entropy"] * min(ratio, 1.0)), n


# ---------------------------------------------------------------------------
# 랜섬노트 (점수 없음, 증거 기록용)
# ---------------------------------------------------------------------------
def find_note_evidence(path):
    """
    새로 생긴 파일이 랜섬노트처럼 보이는지 확인한다.
    반환값: (이름에서 찾은 키워드 목록, 내용에서 찾은 키워드 목록) — 해당 없으면 None

    왜 이름과 내용을 둘 다 보나?
      이름은 공격자가 아무렇게나 지을 수 있지만, 내용은 피해자가 읽고 돈을
      보내야 하므로 "암호화·비트코인·복구" 같은 단어를 피하기 어렵다.
    """
    p = Path(path)
    if p.suffix.lower() not in cfg.NOTE_EXTS:
        return None
    try:
        if p.stat().st_size > cfg.NOTE_MAX_BYTES:
            return None
        with open_shared(p) as f:
            text = f.read().decode("utf-8", errors="ignore").lower()
    except OSError:
        return None
    name = p.name.lower()
    name_hits = [k for k in cfg.NOTE_NAME_KEYWORDS if k in name]
    content_hits = [k for k in cfg.NOTE_CONTENT_KEYWORDS if k in text]
    if name_hits or len(content_hits) >= cfg.NOTE_MIN_CONTENT_HITS:
        return name_hits, content_hits
    return None


# ---------------------------------------------------------------------------
# 공통
# ---------------------------------------------------------------------------
def prune(records, now):
    """기록장에서 윈도우(WINDOW_SECONDS)보다 오래된 기록을 앞에서부터 버린다."""
    while records and now - records[0][0] > cfg.WINDOW_SECONDS:
        records.popleft()


def total_risk(signals):
    """신호별 점수를 모두 더하고, 100을 넘지 않게 자른다."""
    return min(100, sum(signals.values()))
