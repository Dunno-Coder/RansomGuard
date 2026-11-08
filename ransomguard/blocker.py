"""
blocker.py — 탐지 엔진이 지목한 공격 프로세스를 멈추고 종료한 뒤, 다시 실행되지 못하게 막는다

역할 분담:
  detector.py = 판단 (무슨 일이 일어났나 + 누가 하고 있나)
  blocker.py  = 실행 (넘겨받은 프로세스를 멈추고 종료, 재실행 감시)

차단 순서와 그 이유:
  1) 확인: 넘겨받은 PID 가 정말 그 프로세스인가? (PID 재사용 확인)
     Windows 는 끝난 프로세스의 번호(PID)를 새 프로세스에 다시 준다.
     범인을 찾은 순간과 죽이는 순간 사이에 범인이 끝나고 같은 번호를 다른 프로그램이
     받았다면, 엉뚱한 프로그램을 죽이게 된다. 그래서 "시작 시각"까지 같은지 확인한다.
     (번호는 재사용돼도 "번호 + 시작 시각" 조합은 겹치지 않는다)
  2) 보호 목록 확인: Windows 핵심 프로세스, 탐지 엔진 자신, 탐지 엔진을 실행한 창은 절대 죽이지 않는다.
     오탐 하나로 시스템 전체가 멈추는 것은 랜섬웨어만큼 큰 피해이기 때문이다.
  3) 일시정지(suspend) → 종료(kill)
     바로 죽이지 않고 먼저 "얼려" 두는 이유: 범인이 자식 프로세스를 여러 개 띄워
     암호화를 나눠 하는 경우, 하나씩 죽이는 사이 나머지가 계속 암호화한다.
     전부 먼저 얼려서 암호화를 동시에 멈춘 다음, 차례로 종료한다.
  4) 기록: 무엇을 왜 죽였는지 log.jsonl 과 차단 목록(blocked_processes.json)에 남긴다.
  5) 재실행 방지: 새로 뜨는 프로세스를 계속 지켜보다가, 차단 목록과 같은 프로그램이면 즉시 종료한다.

재실행 방지에서 "같은 프로그램"을 어떻게 알아보나?
  이름이나 경로가 아니라 실행 파일 내용의 SHA-256 해시(지문)로 알아본다.
  공격자가 파일 이름을 바꾸거나 다른 폴더에 복사해서 다시 실행해도 내용이 같으면 잡힌다.
  단, python.exe 같은 "통역 프로그램"은 그 자체가 아니라 실행한 스크립트 파일의 지문을 쓴다.
  (python.exe 를 막으면 탐지 엔진도 python 이라 같이 막히기 때문)

왜 실행 파일을 지우거나 옮기지 않나?
  범인 파일은 보호 폴더 밖 어디에나 있을 수 있다. "보호 폴더·백업 폴더 밖은 건드리지
  않는다"는 안전 원칙 때문에, 파일은 그대로 두고 "실행되면 바로 끈다"로 막는다.

사용법 (오탐으로 차단된 프로그램을 풀어 줄 때):
  python main.py blocklist               → 차단 목록 보기
  python main.py blocklist --unblock 1   → 1번 항목 차단 해제
"""

import hashlib
import json
import os
import threading
import time
from datetime import datetime
from pathlib import Path

import psutil

from . import config as cfg
from . import ui
from .logger import log_event


def _sha256(path):
    """파일 내용의 SHA-256 지문 (backup.file_sha256 과 같은 방식, 1MB씩 읽는다)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _target_file(proc):
    """
    이 프로세스를 "알아볼" 기준 파일을 돌려준다.
      - 보통 프로그램: 실행 파일 자체 (예: evil.exe)
      - 통역 프로그램(python, powershell 등): 명령줄에 적힌 스크립트 파일 (예: evil.py)
    알아볼 수 없으면(python -c "..." 처럼 파일 없이 실행) None.
    """
    exe = Path(proc.exe())
    if exe.name.lower() not in cfg.INTERPRETERS:
        return exe
    try:
        cwd = Path(proc.cwd())
    except psutil.Error:
        cwd = None
    for arg in proc.cmdline()[1:]:
        if arg.startswith("-") or arg.startswith("/"):
            continue                       # 옵션(-u, /c 등)은 건너뛴다
        p = Path(arg)
        if not p.is_absolute() and cwd:
            p = cwd / p                    # 상대 경로는 그 프로세스의 작업 폴더 기준
        if p.is_file():
            return p.resolve()
    return None


def _load_entries():
    """
    차단 목록 파일을 읽는다. 없으면 빈 목록.

    파일이 비었거나 깨져 있으면?
      방어 시스템 전체가 멈추면 안 된다. 차단 목록은 "부가 기능(재실행 방지)"의 기록일 뿐인데,
      이것 때문에 탐지·차단·복구까지 못 켜지면 그게 더 큰 피해다.
      그래서 깨진 파일은 지우지 않고 옆에 따로 보관(.broken)해 두고, 빈 목록으로 시작한다.
      (보관하는 이유: 무엇이 들어 있었는지 나중에 사람이 확인할 수 있게)
    """
    if not cfg.BLOCKLIST_FILE.exists():
        return []
    try:
        with cfg.BLOCKLIST_FILE.open(encoding="utf-8") as f:
            entries = json.load(f)
        if not isinstance(entries, list):
            raise ValueError("목록 형식이 아님")
        return entries
    except (OSError, ValueError) as exc:     # json 오류(JSONDecodeError)도 ValueError 의 한 종류
        broken = cfg.BLOCKLIST_FILE.with_name(
            f"{cfg.BLOCKLIST_FILE.stem}.{datetime.now():%Y%m%d_%H%M%S}.broken")
        try:
            os.replace(cfg.BLOCKLIST_FILE, broken)
            where = f"{broken.name} 로 옮겨 둠"
        except OSError:
            where = "옮기지 못함"
        reason = f"차단 목록 파일을 읽을 수 없어 빈 목록으로 시작 ({exc}) — 원래 파일은 {where}"
        ui.warn(reason)
        log_event("block", reason=reason)
        return []


def _save_entries(entries):
    tmp = cfg.BLOCKLIST_FILE.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(entries, f, ensure_ascii=False, indent=1)
    os.replace(tmp, cfg.BLOCKLIST_FILE)   # 반쯤 쓰인 파일이 남지 않게 한 번에 교체


class Blocker:
    def __init__(self, dry_run=None):
        self.dry_run = cfg.BLOCK_DRY_RUN if dry_run is None else dry_run
        # 보호할 PID: 나 자신 + 나를 실행한 프로세스들(터미널, IDE 등)
        me = psutil.Process()
        self.protected_pids = {0, 4, me.pid} | {p.pid for p in me.parents()}
        self.entries = _load_entries()
        self._stop = threading.Event()
        self._guard = None
        self._lock = threading.Lock()
        self.last_reason = None   # 마지막 차단 결과 (화면 표시용)

    # ------------------------------------------------------------------
    # 보호 확인
    # ------------------------------------------------------------------
    def _protected_reason(self, proc):
        """죽이면 안 되는 프로세스면 그 이유를, 아니면 None 을 돌려준다."""
        if proc.pid in self.protected_pids:
            return "탐지 엔진 자신 또는 탐지 엔진을 실행한 프로그램"
        try:
            if proc.name().lower() in cfg.PROTECTED_PROCESS_NAMES:
                return f"Windows 핵심 프로세스({proc.name()})"
        except psutil.Error:
            pass
        return None

    # ------------------------------------------------------------------
    # 차단 (탐지 엔진이 경보 때 부른다)
    # ------------------------------------------------------------------
    def block(self, culprit, score):
        """
        culprit: culprit.py 가 돌려준 dict (pid, name, exe, create_time ...) 또는 None
        돌려주는 값: 범인 프로세스를 실제로 종료했으면 True
        """
        if not culprit:
            self._record(risk_score=score,
                      reason="차단 실패: 범인 프로세스를 특정하지 못함 (Sysmon 확인 필요)")
            return False

        pid = culprit["pid"]
        try:
            proc = psutil.Process(pid)
            # 1) PID 재사용 확인: 시작 시각이 다르면 다른 프로그램이다
            if abs(proc.create_time() - culprit["create_time"]) > 0.01:
                self._record(risk_score=score, process=culprit["name"], pid=pid,
                          reason="차단 취소: 같은 PID 를 다른 프로세스가 쓰고 있음 (PID 재사용)")
                return False
        except psutil.NoSuchProcess:
            self._record(risk_score=score, process=culprit["name"], pid=pid,
                      reason="차단 불필요: 범인 프로세스가 이미 종료됨")
            return False

        # 2) 보호 목록 확인
        why = self._protected_reason(proc)
        if why:
            self._record(risk_score=score, process=culprit["name"], pid=pid,
                      reason=f"차단 거부: 보호 대상 — {why}")
            return False

        # 3) 죽이기 "전에" 정보를 모아 둔다 (죽고 나면 경로·명령줄을 읽을 수 없다)
        info = self._describe(proc)

        if self.dry_run:
            self._record(risk_score=score, process=info["name"], pid=pid,
                      reason=f"[연습 모드] 종료했을 프로세스: {info['cmdline']}")
            return False

        killed_children = self._kill_tree(proc)
        alive = proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE

        # 4) 기록 + 차단 목록에 추가
        entry = {**info, "time": datetime.now().isoformat(timespec="seconds"),
                 "risk_score": score, "children_killed": killed_children}
        never = {p.resolve() for p in cfg.NEVER_BLOCKLIST}
        if info["target"] and Path(info["target"]).resolve() in never:
            guard = "재실행 감시 제외(방어 시스템 실행 파일)"
        elif info["sha256"]:
            with self._lock:
                if info["sha256"] not in {e["sha256"] for e in self.entries}:
                    self.entries.append(entry)
                    _save_entries(self.entries)
            guard = "재실행 감시 등록"
        else:
            guard = "재실행 감시 불가(실행한 파일을 알 수 없음)"
        result = "종료 실패" if alive else "종료 완료"
        self._record(risk_score=score, process=info["name"], pid=pid,
                  reason=f"공격 프로세스 {result} (자식 {killed_children}개 포함), {guard}",
                  exe=info["exe"], target=info["target"])
        return not alive

    def _record(self, **fields):
        """차단 결과를 log.jsonl 에 남기고, 화면에 보여 줄 수 있게 기억해 둔다."""
        self.last_reason = fields["reason"]
        log_event("block", **fields)

    def _describe(self, proc):
        target = _target_file(proc)
        return {
            "pid": proc.pid,
            "name": proc.name(),
            "exe": proc.exe(),
            "cmdline": " ".join(proc.cmdline()),
            "target": str(target) if target else None,
            "size": target.stat().st_size if target else None,
            "sha256": _sha256(target) if target else None,
        }

    def _kill_tree(self, proc):
        """범인과 그 자식들을 모두 얼린 뒤 종료한다. 종료한 자식 수를 돌려준다."""
        try:
            children = proc.children(recursive=True)
        except psutil.Error:
            children = []
        targets = [p for p in [proc] + children if not self._protected_reason(p)]
        for p in targets:                  # 먼저 전부 얼린다 → 암호화가 동시에 멈춘다
            try:
                p.suspend()
            except psutil.Error:
                pass
        for p in targets:                  # 그다음 하나씩 종료
            try:
                p.kill()
            except psutil.Error:
                pass
        psutil.wait_procs(targets, timeout=3)
        return len(targets) - 1

    # ------------------------------------------------------------------
    # 재실행 방지
    # ------------------------------------------------------------------
    def start_guard(self):
        """새로 뜨는 프로세스를 지켜보는 감시를 별도 스레드로 시작한다."""
        if self._guard is None:
            self._guard = threading.Thread(target=self._guard_loop, daemon=True,
                                           name="RelaunchGuard")
            self._guard.start()

    def stop_guard(self):
        self._stop.set()

    def _guard_loop(self):
        # 처음엔 known 이 비어 있으므로 "이미 떠 있는" 프로세스도 한 번 다 검사한다
        # (지난번에 차단한 프로그램이 탐지 엔진이 꺼진 사이 다시 실행됐을 수 있다).
        known = set()
        while not self._stop.is_set():
            now = set(psutil.pids())
            if self.entries:
                for pid in now - known:    # 새로 생긴 프로세스만 검사 → 가볍다
                    self._check_relaunch(pid)
            known = now
            self._stop.wait(cfg.GUARD_INTERVAL)

    def _check_relaunch(self, pid):
        try:
            proc = psutil.Process(pid)
            if self._protected_reason(proc):
                return
            target = _target_file(proc)
            if target is None:
                return
            # 지문 계산은 비싸므로, 크기가 차단 목록 중 하나와 같을 때만 계산한다
            size = target.stat().st_size
            with self._lock:
                by_hash = {e["sha256"]: e for e in self.entries if e["size"] == size}
            if not by_hash:
                return
            digest = _sha256(target)
            if digest not in by_hash:
                return
            name = proc.name()
            self._kill_tree(proc)
        except (psutil.Error, OSError):
            return   # 그사이 끝났거나 읽을 권한이 없는 프로세스
        log_event("block", process=name, pid=pid,
                  reason=f"재실행 차단: 이전에 차단한 프로그램({by_hash[digest]['target']})이 "
                         f"다시 실행되어 즉시 종료", target=str(target))
        ui.event("alert", "재실행 차단", f"{Path(target).name}  (PID {pid}) 즉시 종료")


# ----------------------------------------------------------------------
# 차단 목록 관리 (오탐 해제용)
# ----------------------------------------------------------------------
def manage(unblock=None):
    """unblock 이 없으면 차단 목록을 보여 주고, 번호가 있으면 그 항목을 차단 해제한다."""
    entries = _load_entries()
    if unblock is None:
        if not entries:
            ui.event("info", "차단 목록", "비어 있음")
            return
        ui.event("info", "차단 목록", f"{len(entries)}개 — 해제: python main.py blocklist --unblock 번호")
        ui.table(["번호", "차단 시각", "프로그램", "경로"],
                 [[i, e["time"].replace("T", " "), Path(e["target"]).name, e["target"]]
                  for i, e in enumerate(entries, 1)])
        return

    if not 1 <= unblock <= len(entries):
        ui.error(f"{unblock}번 항목이 없습니다.", "python main.py blocklist 로 번호를 확인하세요.")
        return
    removed = entries.pop(unblock - 1)
    _save_entries(entries)
    log_event("block", process=removed["name"],
              reason=f"차단 해제 (사람이 직접): {removed['target']}")
    ui.event("ok", "차단 해제", Path(removed["target"]).name)
    ui.note("방어 시스템이 켜져 있다면 껐다 켜야 반영됩니다.")
