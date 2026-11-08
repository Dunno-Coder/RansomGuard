"""
detector.py — 랜섬웨어 행위 기반 탐지 엔진 (1단계: 폴더 감시 뼈대)

지금 단계에서 하는 일:
  ./test_files/ 폴더를 실시간으로 지켜보다가, 파일이 생기거나/바뀌거나/
  지워지거나/이름이 바뀌면 그 사실을 화면에 출력하고 log.jsonl 에 기록한다.

앞으로 얹을 것:
  이 이벤트들을 재료로 삼아 "행위 신호"(변경 급증, 확장자 변경, 엔트로피,
  미끼 파일, 랜섬노트)를 계산하고 위험 점수를 매긴다.
"""

import json
import time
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

    def _report(self, kind, path, is_directory):
        # 폴더 자체의 변화는 무시한다. 우리가 보는 건 "파일"에 대한 행위다.
        # (Windows 는 파일이 바뀌면 그 폴더에도 '수정' 이벤트를 함께 보낸다)
        if is_directory:
            return
        name = Path(path).name
        print(f"[{kind}] {name}")
        log_event("monitor", file=name, reason=f"파일 {kind}")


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
