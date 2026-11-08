"""
culprit.py — 범인 프로세스 찾기  [미완성: 식별 방식 결정 대기 중]

경보가 뜨면 "누가" 파일을 망가뜨리고 있는지 찾아서 차단 모듈에 넘길 정보를 만든다.

현재 상태:
  쓰기량 기반으로 구현했지만 테스트에서 오답이 나왔다.
  - 공격 프로세스만 실행해도 백그라운드 프로그램(Claude 앱, 1,206KB)을 지목한 경우가 있었다.
  - 대용량 쓰기 프로그램이 동시에 돌면 그 프로그램(18MB)을 지목했다 (공격 프로세스는 32KB).
  원인: 파일 변경 알림에 프로세스 정보가 없어서 쓰기량으로 추측하는데,
        쓰기량은 "어디에" 썼는지 구분하지 못한다.
  검토 중인 대안: Sysmon 감사 기록으로 "어떤 프로세스가 어떤 파일을 만들었는지" 직접 확인.

이 파일만 바꾸면 되도록 나눠 두었다. detector.py 는 CulpritFinder 의
start_watch()·find() 만 부르고, find() 가 돌려주는 정보의 모양만 맞으면 된다.
"""

import os
import threading
import time

import psutil

import config as cfg


class CulpritFinder:
    """
    "누가" 파일을 망가뜨리고 있는지 찾는다.

    왜 따로 찾아야 하나?
      watchdog(Windows 알림)은 "어떤 파일이 바뀌었는지"는 알려주지만
      "어떤 프로그램이 바꿨는지"는 알려주지 않는다.

    어떻게 찾나? → 쓰기량이 급증한 프로세스 (행위 기반)
      각 프로세스가 지금까지 디스크에 쓴 총량(write_bytes)을 두 번 재서,
      그 사이에 가장 많이 쓴 프로세스를 범인으로 본다.
      "지금 비정상적으로 많이 쓰고 있는 게 누구인가"를 보는 것이다.

    왜 의심 단계에서 미리 재 두나?
      프로세스 수백 개를 한 번 훑는 데 1~2초가 걸린다. 경보가 뜬 뒤에
      두 번 재면 그만큼 차단이 늦어진다. 점수가 0을 넘는 순간(의심)
      첫 번째 측정을 백그라운드로 해 두고, 경보 때는 한 번만 잰다.

    일부러 안 쓴 방법:
      - "이 파일을 열고 있는 프로세스" 찾기(open_files): Windows 에서 특정
        프로세스를 조회하다 멈춰 버리는 문제가 있어, 실측해 보니 12초 이상 걸렸다.
      - 부하 생성기가 자기 번호를 알려주게 하기: 진짜 랜섬웨어는 그러지 않는다.

    후보 제한 (판단의 일부):
      현재 사용자가 실행했고, Windows 폴더 밖에 있는 프로그램만 후보로 본다.
      백신·검색 색인 같은 시스템 프로세스도 디스크에 많이 쓰기 때문에,
      이를 빼지 않으면 엉뚱한 프로세스를 범인으로 지목하게 된다.
      한계: Windows 폴더에 숨어서 실행되는 랜섬웨어는 후보에서 빠진다.
    """

    def __init__(self):
        self.me = os.getpid()   # 탐지 엔진 자신(로그를 쓰므로 쓰기량이 많다)은 제외
        try:
            self.user = psutil.Process().username()
        except psutil.Error:
            self.user = None
        self.snapshot = None    # {pid: (프로세스, 그때까지 쓴 양)}
        self.snapshot_time = 0.0
        self.thread = None

    def _candidates(self):
        """후보 프로세스 목록 (현재 사용자 + Windows 폴더 밖 + 자기 자신 제외)."""
        windows_dir = os.environ.get("SystemRoot", r"C:\Windows").lower()
        for p in psutil.process_iter(["username", "exe"]):
            if p.pid == self.me:
                continue
            exe = (p.info["exe"] or "").lower()
            if not exe or exe.startswith(windows_dir):
                continue
            if self.user and p.info["username"] != self.user:
                continue
            yield p

    def _take_snapshot(self):
        snap = {}
        for p in self._candidates():
            try:
                snap[p.pid] = (p, p.io_counters().write_bytes)
            except (psutil.Error, OSError):
                pass
        self.snapshot = snap
        self.snapshot_time = time.time()

    def start_watch(self):
        """의심이 시작되면 첫 번째 측정을 백그라운드로 해 둔다 (이미 최근 측정이 있으면 생략)."""
        if self.thread and self.thread.is_alive():
            return
        if self.snapshot and time.time() - self.snapshot_time < cfg.WINDOW_SECONDS:
            return
        self.thread = threading.Thread(target=self._take_snapshot, daemon=True)
        self.thread.start()

    def find(self):
        """
        경보 때 부른다. 범인 정보를 dict 로 돌려주고, 특정하지 못하면 None.
        정보: pid, name(프로그램 이름), exe(실행 파일 경로), cmdline(실행 명령), evidence(근거)
        """
        if self.thread and self.thread.is_alive():
            self.thread.join()          # 첫 번째 측정이 아직 진행 중이면 기다린다
        if not self.snapshot:
            self._take_snapshot()
        wait = cfg.CULPRIT_MIN_GAP - (time.time() - self.snapshot_time)
        if wait > 0:
            time.sleep(wait)

        best, best_delta = None, 0
        for pid, (p, before) in self.snapshot.items():
            try:
                delta = p.io_counters().write_bytes - before
            except (psutil.Error, OSError):
                continue                # 그새 종료된 프로세스
            if delta > best_delta:
                best, best_delta = p, delta
        elapsed = time.time() - self.snapshot_time
        self.snapshot = None            # 다음 경보 때는 새로 잰다

        if best is None or best_delta < cfg.CULPRIT_MIN_WRITE_BYTES:
            return None
        try:
            return {
                "pid": best.pid,
                "name": best.name(),
                "exe": best.exe(),
                "cmdline": " ".join(best.cmdline()),
                "evidence": f"최근 {elapsed:.1f}초간 디스크 쓰기 {best_delta // 1024}KB (후보 중 1위)",
            }
        except (psutil.Error, OSError):
            return None
