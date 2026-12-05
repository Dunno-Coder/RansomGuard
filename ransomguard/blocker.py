"""
blocker.py — 탐지 엔진이 지목한 공격 프로세스를 멈추고 종료한 뒤, 다시 실행되지 못하게 막는다

역할 분담:
  detector.py = 판단 (무슨 일이 일어났나 + 누가 하고 있나)
  blocker.py  = 실행 (넘겨받은 프로세스를 멈추고 종료, 재실행 감시)

차단 순서와 그 이유 (Suspend-First 채증):
  1) 확인: 넘겨받은 PID 가 정말 그 프로세스인가? (PID 재사용 확인)
     Windows 는 끝난 프로세스의 번호(PID)를 새 프로세스에 다시 준다.
     범인을 찾은 순간과 죽이는 순간 사이에 범인이 끝나고 같은 번호를 다른 프로그램이
     받았다면, 엉뚱한 프로그램을 죽이게 된다. 그래서 "시작 시각"까지 같은지 확인한다.
     (번호는 재사용돼도 "번호 + 시작 시각" 조합은 겹치지 않는다)
  2) 보호 목록 확인: Windows 핵심 프로세스, 탐지 엔진 자신, 탐지 엔진을 실행한 창은 절대 죽이지 않는다.
     오탐 하나로 시스템 전체가 멈추는 것은 랜섬웨어만큼 큰 피해이기 때문이다.
  3) 일괄 일시정지(suspend) → 채증(exe, cmdline, sha256) → 일괄 종료(kill)
     채증 도중에도 공격 프로세스와 자식 프로세스가 암호화를 계속하거나 스크립트를 지울 수 있다.
     먼저 부모+자식 트리를 전부 얼려 암호화를 즉시 멈춘 뒤, 멈춘 상태에서 안전하게 채증하고
     마지막에 일괄 종료한다.
  4) 기록: 무엇을 왜 죽였는지 log.jsonl 과 차단 목록(blocked_processes.json)에 남긴다.
  5) 재실행 방지: 새로 뜨는 프로세스를 계속 지켜보다가, 차단 목록과 같은 프로그램이면 즉시 종료한다.

재실행 방지에서 "같은 프로그램"을 어떻게 알아보나? (LOLBins 분기)
  - 일반 실행 파일(block_type="binary_hash"): 실행 파일 바이너리의 SHA-256 해시로 식별한다.
  - LOLBins / 정상 시스템 인터프리터(block_type="script_or_cmdline_hash"):
    python.exe, powershell.exe, cmd.exe 등의 바이너리 해시를 등록하면 정상 시스템 도구나
    RansomGuard 에이전트 자체까지 차단(Self-DoS)된다.
    따라서 실행한 스크립트 파일의 SHA-256 해시(스크립트 파일이 없으면 정규화된 cmdline 해시)를
    차단 키로 등록한다.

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

# 정상 시스템 인터프리터(LOLBins): 바이너리 자체를 차단하면 Self-DoS 가 발생하므로
# 스크립트 파일 해시 또는 정규화된 cmdline 해시로만 차단한다.
LOLBINS = frozenset({
    "python.exe",
    "pythonw.exe",
    "powershell.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
})

BLOCK_TYPE_BINARY = "binary_hash"
BLOCK_TYPE_SCRIPT_OR_CMDLINE = "script_or_cmdline_hash"
_CMDLINE_TARGET_PREFIX = "cmdline:"


def _sha256(path):
    """파일 내용의 SHA-256 지문 (backup.file_sha256 과 같은 방식, 1MB씩 읽는다)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_text(text):
    """정규화된 문자열(cmdline 등)의 SHA-256 지문."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _is_lolbin(exe_path):
    """실행 파일이 LOLBins 또는 설정된 인터프리터인지 확인한다."""
    name = Path(exe_path).name.lower()
    return name in LOLBINS or name in cfg.INTERPRETERS


def _normalize_cmdline(cmdline):
    """
    LOLBins 인라인 실행(스크립트 파일 없이 -c, /c, -EncodedCommand 등)의
    명령줄을 정규화한다. 인자가 없는 단독 실행(예: python.exe)은 Self-DoS 방지를 위해 None.
    """
    if not cmdline or len(cmdline) <= 1:
        return None
    exe_name = Path(cmdline[0]).name.lower()
    args = [arg.strip() for arg in cmdline[1:] if arg and arg.strip()]
    if not args:
        return None
    return f"{exe_name} {' '.join(args)}"


def _find_script_file(proc, cmdline=None):
    """인터프리터 명령줄에서 실제 존재하는 스크립트 파일 경로를 찾는다. 없으면 None."""
    if cmdline is None:
        cmdline = proc.cmdline()
    try:
        cwd = Path(proc.cwd())
    except psutil.Error:
        cwd = None
    for arg in cmdline[1:]:
        if arg.startswith("-") or arg.startswith("/"):
            continue                       # 옵션(-u, /c 등)은 건너뛴다
        p = Path(arg)
        if not p.is_absolute() and cwd:
            p = cwd / p                    # 상대 경로는 그 프로세스의 작업 폴더 기준
        try:
            if p.is_file():
                return p.resolve()
        except OSError:
            continue
    return None


def _target_file(proc):
    """
    이 프로세스를 "알아볼" 기준 파일을 돌려준다.
      - 보통 프로그램: 실행 파일 자체 (예: evil.exe)
      - LOLBins / 통역 프로그램(python, powershell 등): 명령줄에 적힌 스크립트 파일 (예: evil.py)
    알아볼 수 없으면(python -c "..." 처럼 파일 없이 실행) None.
    """
    exe = Path(proc.exe())
    if not _is_lolbin(exe):
        return exe.resolve()
    return _find_script_file(proc)


def _resolve_block_identity(proc, exe_path=None, cmdline=None):
    """
    프로세스의 차단 식별자(block_type, target, size, sha256)를 계산한다.
      - 일반 실행 파일: (binary_hash, 바이너리 경로, 파일 크기, 바이너리 SHA-256)
      - LOLBins:
          1) 스크립트 파일이 있으면: (script_or_cmdline_hash, 스크립트 경로, 파일 크기, 스크립트 SHA-256)
          2) 스크립트 파일이 없고 인자가 있으면: (script_or_cmdline_hash, "cmdline:<정규화>", None, cmdline SHA-256)
          3) 단독 인터프리터 실행(인자 없음): (script_or_cmdline_hash, None, None, None) — Self-DoS 방지
    """
    exe = Path(exe_path) if exe_path else Path(proc.exe())
    if not _is_lolbin(exe):
        resolved = exe.resolve()
        return {
            "block_type": BLOCK_TYPE_BINARY,
            "target": str(resolved),
            "size": resolved.stat().st_size,
            "sha256": _sha256(resolved),
        }

    if cmdline is None:
        cmdline = proc.cmdline()
    script = _find_script_file(proc, cmdline=cmdline)
    if script is not None:
        return {
            "block_type": BLOCK_TYPE_SCRIPT_OR_CMDLINE,
            "target": str(script),
            "size": script.stat().st_size,
            "sha256": _sha256(script),
        }

    normalized = _normalize_cmdline(cmdline)
    if normalized:
        return {
            "block_type": BLOCK_TYPE_SCRIPT_OR_CMDLINE,
            "target": f"{_CMDLINE_TARGET_PREFIX}{normalized}",
            "size": None,
            "sha256": _sha256_text(normalized),
        }

    return {
        "block_type": BLOCK_TYPE_SCRIPT_OR_CMDLINE,
        "target": None,
        "size": None,
        "sha256": None,
    }


def _entry_block_type(entry):
    """기존(레거시) blocked_processes.json 항목과 호환되게 block_type 을 추론한다."""
    btype = entry.get("block_type")
    if btype in (BLOCK_TYPE_BINARY, BLOCK_TYPE_SCRIPT_OR_CMDLINE):
        return btype
    exe = entry.get("exe") or ""
    if exe and _is_lolbin(exe):
        return BLOCK_TYPE_SCRIPT_OR_CMDLINE
    return BLOCK_TYPE_BINARY


def _display_target(target):
    """차단 목록 표·알림에 표시할 짧은 이름."""
    if not target:
        return "-"
    if target.startswith(_CMDLINE_TARGET_PREFIX):
        return target
    return Path(target).name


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
        culprit: security_audit.py 가 돌려준 dict (pid, name, exe, create_time ...) 또는 None
        돌려주는 값: 범인 프로세스를 실제로 종료했으면 True
        """
        if not culprit:
            self._record(risk_score=score,
                      reason="차단 실패: 범인 프로세스를 특정하지 못함 (Windows 파일 감사 4663 확인 필요)")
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

        if self.dry_run:
            info = self._describe(proc)
            self._record(risk_score=score, process=info["name"], pid=pid,
                      reason=f"[연습 모드] 종료했을 프로세스: {info['cmdline']}")
            return False

        # 3) Suspend-First: 부모+자식 트리를 먼저 일괄 suspend() 해 암호화를 즉시 중단한다
        targets = self._suspend_tree(proc)

        # 4) 채증: 프로세스가 멈춘(suspended) 상태에서 exe, cmdline, sha256, block_type 을 수집한다
        info = self._describe(proc)

        # 5) 일괄 kill(): 채증이 끝난 뒤 얼려 둔 모든 대상 프로세스를 종료한다
        killed_children = self._kill_targets(targets, root_pid=proc.pid)
        alive = proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE

        # 6) 기록 + 차단 목록에 추가
        entry = {**info, "time": datetime.now().isoformat(timespec="seconds"),
                 "risk_score": score, "children_killed": killed_children}
        never = {p.resolve() for p in cfg.NEVER_BLOCKLIST}
        target_is_never = (
            bool(info["target"])
            and not info["target"].startswith(_CMDLINE_TARGET_PREFIX)
            and Path(info["target"]).resolve() in never
        )
        if target_is_never:
            guard = "재실행 감시 제외(방어 시스템 실행 파일)"
        elif info["sha256"]:
            with self._lock:
                existing_keys = {(e.get("sha256"), _entry_block_type(e)) for e in self.entries}
                if (info["sha256"], info["block_type"]) not in existing_keys:
                    self.entries.append(entry)
                    _save_entries(self.entries)
            guard = f"재실행 감시 등록({info['block_type']})"
        else:
            guard = "재실행 감시 불가(실행한 스크립트·명령줄을 알 수 없음)"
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
        """프로세스의 실행 정보와 차단 식별자(block_type, target, size, sha256)를 채증한다."""
        exe = proc.exe()
        cmdline = proc.cmdline()
        identity = _resolve_block_identity(proc, exe_path=exe, cmdline=cmdline)
        return {
            "pid": proc.pid,
            "name": proc.name(),
            "exe": exe,
            "cmdline": " ".join(cmdline),
            "block_type": identity["block_type"],
            "target": identity["target"],
            "size": identity["size"],
            "sha256": identity["sha256"],
        }

    def _suspend_tree(self, proc):
        """
        범인과 그 자식들(보호 대상 제외)을 먼저 일괄 suspend() 한다.
        suspend 직전 생성된 자식 프로세스까지 놓치지 않도록 한 번 더 수집해 얼린다.
        """
        suspended = {}

        def _collect_and_suspend():
            try:
                children = proc.children(recursive=True)
            except psutil.Error:
                children = []
            for p in [proc] + children:
                if p.pid in suspended or self._protected_reason(p):
                    continue
                try:
                    p.suspend()
                except psutil.Error:
                    pass
                suspended[p.pid] = p

        _collect_and_suspend()
        _collect_and_suspend()
        return list(suspended.values())

    def _kill_targets(self, targets, root_pid=None):
        """이미 suspend 된 대상 프로세스들을 일괄 kill() 하고 종료한 자식 수를 돌려준다."""
        for p in targets:
            try:
                p.kill()
            except psutil.Error:
                pass
        psutil.wait_procs(targets, timeout=3)
        if root_pid is None:
            return max(0, len(targets) - 1)
        return sum(1 for p in targets if p.pid != root_pid)

    def _kill_tree(self, proc):
        """범인과 그 자식들을 모두 얼린 뒤 종료한다. 종료한 자식 수를 돌려준다."""
        targets = self._suspend_tree(proc)
        return self._kill_targets(targets, root_pid=proc.pid)

    # ------------------------------------------------------------------
    # 재실행 방지
    # ------------------------------------------------------------------
    def start_guard(self):
        """새로 뜨는 프로세스를 지켜보는 감시를 별도 스레드로 시작한다."""
        if not self.dry_run and self._guard is None:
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

    def _match_blocked_entry(self, proc):
        """
        프로세스가 차단 목록과 일치하면 (matched_entry, target_str) 를, 아니면 (None, None) 을 반환한다.
        LOLBins 는 절대로 binary_hash 항목과 대조하지 않아 Self-DoS 를 원천 차단한다.
        """
        exe = Path(proc.exe())
        if not _is_lolbin(exe):
            resolved = exe.resolve()
            size = resolved.stat().st_size
            with self._lock:
                by_hash = {
                    e["sha256"]: e for e in self.entries
                    if _entry_block_type(e) == BLOCK_TYPE_BINARY and e.get("size") == size
                }
            if not by_hash:
                return None, None
            digest = _sha256(resolved)
            if digest in by_hash:
                return by_hash[digest], str(resolved)
            return None, None

        # LOLBins: script_or_cmdline_hash 항목만 대조한다
        cmdline = proc.cmdline()
        script = _find_script_file(proc, cmdline=cmdline)
        if script is not None:
            size = script.stat().st_size
            with self._lock:
                by_hash = {
                    e["sha256"]: e for e in self.entries
                    if _entry_block_type(e) == BLOCK_TYPE_SCRIPT_OR_CMDLINE and e.get("size") == size
                }
            if by_hash:
                digest = _sha256(script)
                if digest in by_hash:
                    return by_hash[digest], str(script)
            return None, None

        normalized = _normalize_cmdline(cmdline)
        if normalized:
            with self._lock:
                by_hash = {
                    e["sha256"]: e for e in self.entries
                    if _entry_block_type(e) == BLOCK_TYPE_SCRIPT_OR_CMDLINE and e.get("size") is None
                }
            if by_hash:
                digest = _sha256_text(normalized)
                if digest in by_hash:
                    return by_hash[digest], f"{_CMDLINE_TARGET_PREFIX}{normalized}"
        return None, None

    def _check_relaunch(self, pid):
        try:
            proc = psutil.Process(pid)
            if self._protected_reason(proc):
                return
            matched, target_str = self._match_blocked_entry(proc)
            if matched is None:
                return
            targets = self._suspend_tree(proc)
            name = proc.name()
            self._kill_targets(targets, root_pid=proc.pid)
        except (psutil.Error, OSError):
            return   # 그사이 끝났거나 읽을 권한이 없는 프로세스
        log_event("block", process=name, pid=pid,
                  reason=f"재실행 차단: 이전에 차단한 프로그램({matched['target']})이 "
                         f"다시 실행되어 즉시 종료", target=target_str)
        ui.event("alert", "재실행 차단", f"{_display_target(target_str)}  (PID {pid}) 즉시 종료")


# ----------------------------------------------------------------------
# 차단 목록 관리 (오탐 해제용)
# ----------------------------------------------------------------------
def manage(unblock=None, clear=False):
    """차단 목록 보기, 단일 번호 해제(--unblock), 또는 전체 초기화(--clear)."""
    entries = _load_entries()
    if clear:
        count = len(entries)
        _save_entries([])
        log_event("block", reason=f"차단 해제 (전체 초기화, {count}건)")
        ui.event("ok", "차단 목록 초기화", f"{count}건 전체 해제 완료")
        return

    if unblock is None:
        if not entries:
            ui.event("info", "차단 목록", "비어 있음")
            return
        ui.event("info", "차단 목록", f"{len(entries)}개 — 해제: python main.py blocklist --unblock 번호 / --clear")
        ui.table(["번호", "차단 시각", "차단 유형", "프로그램", "경로"],
                 [[i, e["time"].replace("T", " "), _entry_block_type(e),
                   _display_target(e.get("target")), e.get("target") or "-"]
                  for i, e in enumerate(entries, 1)])
        return

    if not 1 <= unblock <= len(entries):
        ui.error(f"{unblock}번 항목이 없습니다.", "python main.py blocklist 로 번호를 확인하세요.")
        return
    removed = entries.pop(unblock - 1)
    _save_entries(entries)
    log_event("block", process=removed["name"],
              reason=f"차단 해제 (사람이 직접): {removed['target']}")
    ui.event("ok", "차단 해제", _display_target(removed.get("target")))
    ui.note("방어 시스템이 켜져 있다면 껐다 켜야 반영됩니다.")
