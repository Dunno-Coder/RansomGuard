"""
ui.py — 화면 출력 모양을 한 곳에서 정한다

왜 한 곳에 모으나?
  탐지·차단·복구가 각자 print 하면 줄 모양이 제각각이 되고, 중요한 줄(경보·차단·피해 0)이
  파일 이벤트 사이에 묻힌다. 출력은 전부 이 파일의 함수를 거치게 해서
  "시각 | 종류 | 내용" 세 칸으로 맞춘다. log.jsonl 기록과는 별개다 (화면 모양만 담당).

rich 라이브러리가 있으면 색을 쓰고, 없으면 같은 모양을 색 없이 출력한다.
  → rich 가 없는 PC 에서도 프로그램이 멈추지 않는다.

특수 기호(✔, ─ 같은 것)를 쓰지 않는 이유:
  한국어 Windows 콘솔은 이런 기호를 글꼴에 따라 한 칸 또는 두 칸으로 그려서 줄 맞춤이 깨진다.
  그래서 종류는 "색깔 배지"로, 위험 점수 막대는 "배경색을 칠한 빈칸"으로 그린다.
"""

import sys
import unicodedata
from datetime import datetime

# 화면이 파일로 저장(> out.txt)될 때 Windows 는 cp949 로 쓰는데, 거기 없는 글자가 나오면
# 프로그램이 멈춘다. 못 쓰는 글자는 ? 로 바꿔서라도 계속 진행하게 한다.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors="replace")
    except (AttributeError, ValueError):
        pass

try:
    from rich.console import Console
    from rich.text import Text
    _console = Console(highlight=False, soft_wrap=True)
except ImportError:          # rich 가 없으면 색 없이 출력
    _console = None

# 종류 → 배지 색. 빨강 = 공격/차단, 노랑 = 의심, 초록 = 복구 성공, 파랑 = 일반 안내
STYLES = {
    "info": "bold white on blue",
    "warn": "bold black on yellow",
    "alert": "bold white on red",
    "ok": "bold black on green",
    "fail": "bold white on red",
    "plain": "bold",
}
LABEL_CELLS = 13    # 배지 칸 너비 (한글은 한 글자가 두 칸, 가장 긴 '재실행 차단' 기준)
BAR_CELLS = 20      # 위험 점수 막대 길이


def _cells(text):
    """화면에서 차지하는 칸 수. 한글·한자는 두 칸, 영문·숫자는 한 칸."""
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def _pad(text, cells):
    return text + " " * max(0, cells - _cells(text))


def _now():
    return datetime.now().strftime("%H:%M:%S")


def _emit(parts):
    """parts: [(글자, 스타일)] 를 한 줄로 출력한다."""
    if _console is None:
        print("".join(t for t, _ in parts), flush=True)
        return
    line = Text()
    for text, style in parts:
        line.append(text, style=style)
    _console.print(line)


def event(kind, label, text=""):
    """중요한 일 한 줄: 시각 | 배지 | 내용"""
    badge = _pad(f" {label}", LABEL_CELLS)
    _emit([(f" {_now()}  ", "dim"), (badge, STYLES[kind]), (f"  {text}", None)])


def file(text):
    """파일 하나의 변화 (흐린 색, 한 줄). 중요한 줄보다 눈에 덜 띄게."""
    _emit([(" " * 11 + _pad("", LABEL_CELLS) + "  " + text, "dim")])


def risk(score, threshold, detail):
    """위험 점수를 막대로. 임계값을 넘으면 빨강, 절반을 넘으면 노랑."""
    filled = round(BAR_CELLS * min(score, 100) / 100)
    color = "red" if score >= threshold else "yellow" if score >= threshold / 2 else "green"
    if _console is None or _console.color_system is None:   # 색을 못 쓰면 글자로 막대를 그린다
        bar = "#" * filled + "-" * (BAR_CELLS - filled)
        _emit([(f" {_now()}  {_pad(' 위험', LABEL_CELLS)}  {bar} {score:>3}  {detail}", None)])
        return
    _emit([(f" {_now()}  ", "dim"), (_pad(" 위험", LABEL_CELLS), STYLES["plain"]), ("  ", None),
           (" " * filled, f"on {color}"), (" " * (BAR_CELLS - filled), "on grey23"),
           (f" {score:>3}", f"bold {color}"), (f"  {detail}", None)])


def header(title, items):
    """시작할 때 한 번: 제목 + 상태 요약 한 줄"""
    _emit([(f" {title} ", "bold white on blue"), ("  " + "  |  ".join(items), None)])
    _emit([("", None)])


def note(text):
    """보충 설명 (흐린 색)"""
    _emit([("   " + text, "dim")])


def warn(text, hint=None):
    _emit([(" 경고 ", STYLES["warn"]), (f"  {text}", None)])
    if hint:
        note(hint)


def error(text, hint=None):
    _emit([(" 오류 ", STYLES["fail"]), (f"  {text}", None)])
    if hint:
        note(hint)


def step(number, ok, label, detail="", hint=None):
    """점검 단계 한 줄 (python main.py check)"""
    badge = " 정상 " if ok else " 문제 "
    _emit([(f" {number}. ", "bold"), (badge, STYLES["ok" if ok else "fail"]),
           (f"  {_pad(label, 22)}{detail}", None)])
    if hint:
        note(hint)


def table(columns, rows):
    """테두리 없는 표 (차단 목록, 범인 후보 순위 등). 테두리 기호도 줄 맞춤을 깨뜨려서 쓰지 않는다."""
    widths = [max(_cells(str(c)), *(_cells(str(r[i])) for r in rows)) if rows else _cells(str(c))
              for i, c in enumerate(columns)]
    _emit([("   " + "  ".join(_pad(str(c), w) for c, w in zip(columns, widths)), "bold")])
    for r in rows:
        _emit([("   " + "  ".join(_pad(str(v), w) for v, w in zip(r, widths)), None)])


def verify_result(result):
    """피해 0 검증 결과 (verify.verify() 가 돌려준 dict) 를 한 줄로."""
    if result["ok"]:
        event("ok", "피해 0", f"{result['total']}개 파일 SHA-256 전부 일치")
    else:
        event("fail", "검증 실패", f"{result['total']}개 중 {result['matched']}개 일치")
        for label, names in (("내용 다름", result["changed"]), ("없어짐", result["missing"]),
                             ("백업에 없던 파일", result["extra"])):
            if names:
                more = f" 외 {len(names) - 3}개" if len(names) > 3 else ""
                note(f"{label} {len(names)}개: {', '.join(names[:3])}{more}")
    if result["vault_bad"]:
        warn(f"백업 폴더 손상 {len(result['vault_bad'])}개", "python main.py backup 으로 백업을 새로 뜨세요.")
