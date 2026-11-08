"""
detector.py — 랜섬웨어 행위 기반 탐지 엔진

지금까지 만든 것:
  1단계: ./test_files/ 폴더 감시 → 파일 이벤트 출력·기록
  2단계: "변경 급증" 신호 + 위험 점수 합산 뼈대   ← 지금

앞으로 얹을 것 (2단계에서 만든 점수 틀에 끼워 넣는다):
  확장자 일괄 변경, 엔트로피 급증, 미끼 파일 변경, 랜섬노트 생성
"""

import json
import time
from collections import deque
from datetime import datetime
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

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

# 신호별 가중치(최고점). 모든 신호를 더한 뒤 100으로 자른다.
# 지금은 변경 급증만 있고, 나머지는 다음 단계에서 채운다.
WEIGHTS = {
    "burst": 30,
}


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
        self.last_score = 0     # 직전 위험 점수 (점수가 바뀔 때만 기록하려고)
        self.alerted = False    # 이미 경보를 냈는지 (같은 공격에 경보를 반복하지 않게)

    def on_created(self, event):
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
        print(f"[이름변경] {src} → {dest}")
        log_event("monitor", file=dest, reason=f"이름 변경: {src} → {dest}")
        # 바뀌기 전 이름으로 센다. 원래 있던 파일 하나가 공격당한 것이므로,
        # 수정 후 이름 변경을 당해도 같은 파일로 한 번만 세어진다.
        self._analyze(src)

    def _report(self, kind, path, is_directory):
        # 폴더 자체의 변화는 무시한다. 우리가 보는 건 "파일"에 대한 행위다.
        # (Windows 는 파일이 바뀌면 그 폴더에도 '수정' 이벤트를 함께 보낸다)
        if is_directory:
            return
        name = Path(path).name
        print(f"[{kind}] {name}")
        log_event("monitor", file=name, reason=f"파일 {kind}")
        self._analyze(name)

    def _analyze(self, name):
        """이벤트 하나가 들어올 때마다 신호를 다시 계산하고 점수를 매긴다."""
        now = time.time()
        self.recent.append((now, name))

        # 윈도우 밖으로 밀려난(WINDOW_SECONDS 보다 오래된) 기록은 버린다.
        while self.recent and now - self.recent[0][0] > WINDOW_SECONDS:
            self.recent.popleft()

        # 이벤트 "개수"가 아니라 "서로 다른 파일 수"를 센다.
        # Windows 는 파일 하나를 저장할 때도 생성·수정 이벤트를 여러 번 보내므로,
        # 이벤트 개수로 세면 실제보다 부풀려진다. set 은 중복을 자동으로 없앤다.
        distinct = len({fname for _, fname in self.recent})

        signals = {"burst": burst_score(distinct)}
        score = total_risk(signals)

        # 점수가 바뀔 때만 detect 를 기록한다. 매 이벤트마다 쓰면 로그가 넘친다.
        if score != self.last_score and score > 0:
            reason = f"최근 {WINDOW_SECONDS}초간 파일 {distinct}개 변경 (변경 급증 +{signals['burst']})"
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
def main():
    if not WATCH_DIR.exists():
        print(f"감시 폴더가 없습니다: {WATCH_DIR}")
        print("먼저 'python setup_test_files.py' 를 실행하세요.")
        return

    observer = Observer()
    # recursive=True: test_files 안의 하위 폴더까지 감시.
    # 감시 범위는 WATCH_DIR 하나로 고정 — 다른 폴더는 절대 보지 않는다.
    observer.schedule(RansomEventHandler(), str(WATCH_DIR), recursive=True)
    observer.start()

    print(f"[감시 시작] {WATCH_DIR}")
    print(f"윈도우 {WINDOW_SECONDS}초 / 경보 임계값 {ALERT_THRESHOLD}점")
    print("종료하려면 Ctrl+C 를 누르세요.\n")
    log_event("monitor", reason="감시 시작")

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
