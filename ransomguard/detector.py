"""
detector.py — 랜섬웨어 행위 기반 탐지 엔진 (python main.py run 으로 실행)

지금까지 만든 것:
  1단계: ./test_files/ 폴더 감시 → 파일 이벤트 출력·기록
  2단계: "변경 급증" 신호 + 위험 점수 합산 뼈대
  3단계: "확장자 일괄 변경" 신호
  4단계: "엔트로피 급증" 신호 (기준선 대비 변화량으로 판정)
  5단계: 랜섬노트 감지 (점수 없이 증거로만 기록)
  6단계: "미끼 파일 변경" 신호
  7단계: Windows 보안 이벤트 4663의 파일 경로로 경보를 일으킨 프로세스를 식별하고 차단 모듈에 전달.
         프로세스를 특정할 수 없으면 사유를 기록하고 탐지를 계속한다.

파일 구성은 ransomguard/__init__.py 에 정리되어 있다.

경보 이후의 흐름: 경보 → 차단(blocker) → 복원(recover) → 검증(verify)

역할 분담:
  detector.py = 판단 (무슨 일이 일어났나 + 누가 하고 있나)
  blocker.py  = 실행 (넘겨받은 프로세스를 멈추고 종료)

"""

import threading
import time
from collections import deque
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from . import config as cfg
from . import ui
from .backup import SuspiciousFolderError, create_snapshot
from .blocker import Blocker
from .security_audit import AuditCulpritFinder, EVENT_ID
from .logger import log_event
from .recover import restore_all
from .verify import verify
from .signals import (ENTROPY_MODE_HEADER, burst_score, detect_entropy_jump,
                      entropy_score, ext_score, file_entropy_profile,
                      find_note_evidence, is_temp, prune, total_risk)


# ---------------------------------------------------------------------------
# 파일 이벤트 처리기
# ---------------------------------------------------------------------------
def _rel_key(path):
    """WATCH_DIR 기준 상대 경로(POSIX '/' 구분)를 돌려준다. 범위 밖이면 파일명."""
    p = Path(path)
    try:
        return p.resolve().relative_to(cfg.WATCH_DIR.resolve()).as_posix()
    except ValueError:
        return p.name


class RansomEventHandler(FileSystemEventHandler):
    """
    watchdog 이 "파일에 무슨 일이 생겼다"고 알려줄 때 호출되는 함수 모음.

    watchdog 동작 방식:
      운영체제(Windows)는 폴더 변화가 생기면 알림을 보내준다.
      watchdog 은 그 알림을 받아 아래 on_xxx 함수를 자동으로 불러준다.
      → 우리가 1초마다 폴더를 뒤지는 방식(폴링)보다 빠르고 가볍다.
    """

    def __init__(self, on_alert=None):
        super().__init__()
        # 경보가 뜨면 부를 함수 (차단 모듈이 여기에 연결된다).
        # 탐지 엔진은 "누가 범인인지"까지만 판단하고, 실제로 멈추고 죽이는 건 이 함수가 한다.
        self.on_alert = on_alert
        self.culprit = AuditCulpritFinder()
        self.related_paths = deque()
        # 최근 이벤트 기록장: (시각, 파일명) 을 순서대로 쌓는다.
        # deque 는 앞에서 빼고 뒤에 넣는 게 빠른 목록이다.
        # → 오래된 기록을 앞에서부터 버리는 슬라이딩 윈도우에 딱 맞다.
        self.recent = deque()
        # 확장자 변경 기록장: (시각, 원래 파일명, 새 확장자)
        self.ext_changes = deque()
        # 엔트로피 급증 기록장: (시각, 원래 파일명, entropy_mode)
        self.entropy_jumps = deque()
        # 기준선(baseline): 감시 시작 시점의 파일별 엔트로피({"full": ..., "head": ...}).
        # 하위 폴더 동명 파일 충돌을 막기 위해 WATCH_DIR 기준 상대 경로를 키로 쓴다.
        self.baseline = {}
        # 감시 시작 때 이미 있던 파일들(상대 경로). 랜섬노트는 "새로 생긴" 파일만 검사한다.
        self.initial_files = set()
        for p in cfg.WATCH_DIR.rglob("*"):
            if p.is_file():
                rel = _rel_key(p)
                self.initial_files.add(rel)
                prof = file_entropy_profile(p)
                if prof is not None:
                    self.baseline[rel] = prof
        # 이미 기록한 랜섬노트 (같은 노트를 여러 번 기록하지 않게)
        self.notes_found = set()
        # 미끼 파일이 건드려진 기록장: (시각, 미끼 파일 이름, 무슨 일이 있었나)
        self.canary_hits = deque()
        self.last_score = 0     # 직전 위험 점수 (점수가 바뀔 때만 기록하려고)
        self.alerted = False    # 이미 경보를 냈는지 (같은 공격에 경보를 반복하지 않게)
        self.alert_seq = 0      # 경보 세대 카운터 (이전 실패 쿨다운 타이머가 새 경보를 덮어쓰지 않게)
        self.last_entropy_mode = None
        self._alert_thread = None
        # watchdog, AlertResponder, AlertCooldown 스레드 간 공유 상태 보호용 락
        self._state_lock = threading.Lock()
        # 복원 중에는 이벤트를 무시한다. 복원도 파일을 대량으로 바꾸고 미끼 파일까지 되돌리므로,
        # 무시하지 않으면 "복원 작업"을 "공격"으로 오인해 경보를 또 낸다.
        self.paused = False
        # 화면에 이미 보여 준 파일: 같은 파일은 WINDOW_SECONDS 동안 한 줄만 보여 준다
        self.shown = {}

    def _show_file(self, key, text):
        """파일 하나의 변화를 흐린 색으로 한 줄. 같은 파일에 이벤트가 여러 번 와도 한 번만."""
        if not cfg.LOG_MONITOR:          # --quiet 면 화면에 띄우지 않는다
            return
        now = time.time()
        if now - self.shown.get(key, 0) < cfg.WINDOW_SECONDS:
            return
        if len(self.shown) > 5000:       # 오래 켜 두어도 기억이 끝없이 늘지 않게
            self.shown = {k: t for k, t in self.shown.items() if now - t < cfg.WINDOW_SECONDS}
        self.shown[key] = now
        ui.file(text)

    def dispatch(self, event):
        # watchdog 이 on_created 등을 부르기 전에 거치는 입구. 여기서 한 번에 거른다.
        with self._state_lock:
            if self.paused:
                return
        super().dispatch(event)

    def set_paused(self, paused):
        """복원 중 이벤트 무시 상태를 스레드 안전하게 전환한다."""
        with self._state_lock:
            self.paused = bool(paused)

    def release_alert_if_seq(self, expected_seq):
        """예약 시점과 세대(alert_seq)가 같고 일시정지(복원) 중이 아닐 때만 alerted 를 해제한다."""
        with self._state_lock:
            if self.alert_seq == expected_seq and not self.paused:
                self.alerted = False
                return True
            return False

    def reset(self):
        """복원이 끝난 뒤 공격 때 쌓인 기록을 비우고, 다음 공격을 처음부터 다시 판단한다."""
        with self._state_lock:
            for records in (self.recent, self.ext_changes, self.entropy_jumps,
                            self.canary_hits, self.related_paths):
                records.clear()
            self.last_score = 0
            self.alerted = False
            self.last_entropy_mode = None
            self.alert_seq += 1

    def on_created(self, event):
        if not event.is_directory:
            self._check_new_copy(event.src_path)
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
        src_rel = _rel_key(event.src_path)
        dest_rel = _rel_key(event.dest_path)
        src_name = Path(event.src_path).name
        dest_name = Path(event.dest_path).name
        if cfg.LOG_MONITOR:
            log_event("monitor", file=dest_rel, reason=f"이름 변경: {src_rel} → {dest_rel}")

        # 확장자 변경 방식 (가): 이름 바꾸기. 바뀌기 전후의 확장자를 비교한다.
        # Path("메모.txt.locked").suffix → ".locked" (마지막 점 뒤만 본다)
        old_ext = Path(src_name).suffix.lower()
        new_ext = Path(dest_name).suffix.lower()
        if old_ext != new_ext and not (is_temp(src_name) or is_temp(dest_name)):
            with self._state_lock:
                self.ext_changes.append((time.time(), src_rel, new_ext))

        # 이름이 바뀐 파일의 내용도 확인한다 (기준선은 원래 상대 경로로 찾는다)
        jump = self._check_entropy(event.dest_path, original=src_rel)
        self._show_file(src_rel, _jump_text(src_rel, jump) if jump else f"{src_rel} → {dest_rel}")
        self._check_canary(src_name, f"이름 변경 → {dest_name}")

        # 바뀌기 전 상대 경로로 센다. 원래 있던 파일 하나가 공격당한 것이므로,
        # 수정 후 이름 변경을 당해도 같은 파일로 한 번만 세어진다.
        self._analyze(src_rel, event.src_path, event.dest_path)

    def _check_entropy(self, path, original=None):
        """
        파일 내용의 전체 엔트로피와 앞 4KB 헤더 엔트로피가 기준선보다 크게 뛰었는지 확인한다.
        처음 급증한 경우 detect_entropy_jump() 결과 dict 를 돌려준다. 아니면 None.

        왜 기준선과 비교하나?
          zip·jpg 같은 압축 파일은 원래부터 엔트로피가 높다. "높은 파일"을 모두
          잡으면 사진 폴더만 열어도 오탐이 난다. 원래보다 크게 오른 경우만 세면
          이런 오탐을 피할 수 있다. (압축 파일은 이미 8에 가까워 더 오를 수 없다)
        """
        p = Path(path)
        if is_temp(p.name):
            return
        rel = _rel_key(p)
        # 기준선 찾기: 같은 상대 경로 → 없으면 원래 상대 경로(이름 변경) →
        # 없으면 마지막 확장자를 뗀 상대 경로("sub/메모.txt.locked" → "sub/메모.txt")
        original = original or rel
        before = self.baseline.get(original)
        if before is None:
            orig_rel = Path(rel).with_name(Path(rel).stem).as_posix()
            before = self.baseline.get(orig_rel)
            if before is not None:
                original = orig_rel
        after = file_entropy_profile(p)
        if after is None:
            return
        if before is None:
            # 비교할 기준이 없는 새 파일(다운로드한 zip 등)은 세지 않는다.
            # 대신 기준선에 등록해서 다음 변경부터 비교한다.
            self.baseline[rel] = after
            return
        jump = detect_entropy_jump(before, after)
        if jump is not None:
            # 같은 파일에 수정 이벤트가 여러 번 와도 "처음 급증"만 화면에 알리도록 돌려준다
            with self._state_lock:
                first = original not in {item[1] for item in self.entropy_jumps}
                self.entropy_jumps.append((time.time(), original, jump["mode"]))
            # 급증한 파일은 기준선을 갱신하지 않는다 (원래 값을 기억해 둬야 이후에도 비교 가능)
            return jump if first else None
        else:
            # 정상적인 수정이면 기준선을 새 값으로 갱신한다
            self.baseline[original] = after

    def _check_new_copy(self, path):
        """
        확장자 변경 방식 (나): 새로 쓰고 원본 지우기.
        "메모.txt.locked" 가 새로 생겼을 때, 마지막 확장자를 떼어 본 이름
        "메모.txt" 의 원본이 같은 폴더에 있으면 확장자를 바꾼 사본으로 본다.

        한계: 원본을 "먼저" 지우고 사본을 쓰면 원본이 이미 없어서 놓친다.
        그 경우는 변경 급증·엔트로피 신호가 보완한다.
        """
        p = Path(path)
        if is_temp(p.name):
            return
        original_path = p.with_name(p.stem)   # "sub/메모.txt.locked" → "sub/메모.txt"
        if original_path.suffix and original_path.exists():
            with self._state_lock:
                self.ext_changes.append((time.time(), _rel_key(original_path), p.suffix.lower()))

    def _report(self, kind, path, is_directory):
        # 폴더 자체의 변화는 무시한다. 우리가 보는 건 "파일"에 대한 행위다.
        # (Windows 는 파일이 바뀌면 그 폴더에도 '수정' 이벤트를 함께 보낸다)
        if is_directory:
            return
        rel = _rel_key(path)
        name = Path(path).name
        if cfg.LOG_MONITOR:
            log_event("monitor", file=rel, reason=f"파일 {kind}")
        jump = self._check_entropy(path) if kind in ("생성", "수정") else None
        # 화면에는 "눈여겨볼 변화"만 파일당 한 줄 보여 준다. 평범한 수정은 생략 (log.jsonl 에는 전부 남음)
        if jump:
            self._show_file(rel, _jump_text(rel, jump))
        elif kind == "삭제":
            self._show_file(rel, f"{rel}  삭제")
        elif kind == "생성":
            self._show_file(rel, f"{rel}  새로 생김")
        if kind in ("생성", "수정"):
            self._check_ransom_note(path)
        if kind in ("수정", "삭제"):
            self._check_canary(name, kind)
        self._analyze(rel, path)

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
        if name not in cfg.CANARY_NAMES:
            return
        # 같은 미끼에 이벤트가 여러 번 와도 기록은 한 번만 (미끼마다 따로 기록)
        with self._state_lock:
            first = name not in {n for _, n, _ in self.canary_hits}
            self.canary_hits.append((time.time(), name, what))
        if first:
            reason = f"미끼 파일 {what} — 정상 작업에서는 건드리지 않는 파일"
            ui.event("warn", "미끼 파일", f"{name}  {what}")
            log_event("canary", file=name, risk_score=cfg.WEIGHTS["canary"], reason=reason)

    def _check_ransom_note(self, path):
        """
        새로 생긴 파일이 랜섬노트처럼 보이면 증거로 기록한다. 점수에는 넣지 않는다.

        왜 "생성"뿐 아니라 "수정"에서도 보나?
          파일이 막 생긴 순간에는 아직 내용이 비어 있을 수 있다. 내용이 써진
          직후의 "수정" 이벤트에서 다시 확인해야 내용 키워드를 찾을 수 있다.
        """
        rel = _rel_key(path)
        if rel in self.initial_files or rel in self.notes_found:
            return
        evidence = find_note_evidence(path)
        if evidence is None:
            return
        self.notes_found.add(rel)
        name_hits, content_hits = evidence
        reason = (f"랜섬노트 의심 파일 발견 (이름 키워드: {name_hits or '없음'}, "
                  f"내용 키워드: {content_hits or '없음'}) — 증거 기록, 점수 미반영")
        keywords = ", ".join(list(name_hits or []) + list(content_hits or []))
        ui.event("warn", "랜섬노트", f"{rel}  (키워드 {keywords})")
        # risk_score 는 지금 점수를 그대로 적는다 (노트가 점수를 올리지는 않는다)
        log_event("detect", file=rel, risk_score=self.last_score, reason=reason)

    def _analyze(self, name, *paths):
        """이벤트 하나가 들어올 때마다 신호를 다시 계산하고 점수를 매긴다."""
        now = time.time()
        should_log_detect = False
        should_trigger_alert = False
        alert_seq = 0
        detect_reason = ""
        detect_short = ""

        with self._state_lock:
            self.recent.append((now, name))
            self.related_paths.extend((now, path) for path in paths)
            prune(self.related_paths, now)

            # 윈도우 밖으로 밀려난(WINDOW_SECONDS 보다 오래된) 기록은 버린다.
            prune(self.recent, now)
            prune(self.ext_changes, now)
            prune(self.entropy_jumps, now)
            prune(self.canary_hits, now)

            distinct = len({fname for _, fname in self.recent})
            ext_points, top_ext, ext_files = ext_score(self.ext_changes)
            ent_points, ent_files = entropy_score(self.entropy_jumps)

            signals = {
                "burst": burst_score(distinct),
                "ext": ext_points,
                "entropy": ent_points,
                "canary": cfg.WEIGHTS["canary"] if self.canary_hits else 0,
            }
            score = total_risk(signals)

            ent_modes = {item[2] for item in self.entropy_jumps if len(item) >= 3}
            entropy_mode = (
                ENTROPY_MODE_HEADER if ENTROPY_MODE_HEADER in ent_modes
                else ("full" if ent_modes else None)
            )

            if score != self.last_score and score > 0:
                should_log_detect = True
                parts = []
                if signals["burst"]:
                    parts.append(f"최근 {cfg.WINDOW_SECONDS}초간 파일 {distinct}개 변경 (변경 급증 +{signals['burst']})")
                if signals["ext"]:
                    parts.append(f"{ext_files}개 파일이 {top_ext} 로 일괄 변경 (확장자 +{signals['ext']})")
                if signals["entropy"]:
                    mode_tag = " [header_4kb]" if entropy_mode == ENTROPY_MODE_HEADER else " [full]"
                    parts.append(f"{ent_files}개 파일 내용이 무작위 데이터로 바뀜{mode_tag} (엔트로피 +{signals['entropy']})")
                if signals["canary"]:
                    hit = ", ".join(sorted({n for _, n, _ in self.canary_hits}))
                    parts.append(f"미끼 파일 {hit} 변경 (미끼 +{signals['canary']})")
                detect_reason = " / ".join(parts)
                short_parts = []
                for key, label in SIGNAL_LABELS:
                    if signals[key]:
                        suffix = f"({entropy_mode})" if key == "entropy" and entropy_mode else ""
                        short_parts.append(f"{label}{suffix} +{signals[key]}")
                detect_short = " · ".join(short_parts)

            response_running = self._alert_thread is not None and self._alert_thread.is_alive()
            if score >= cfg.ALERT_THRESHOLD and not self.alerted and not response_running:
                self.alerted = True
                self.alert_seq += 1
                alert_seq = self.alert_seq
                self.last_entropy_mode = entropy_mode
                related_paths = tuple(path for _, path in self.related_paths)
                should_trigger_alert = True
            elif score < cfg.ALERT_THRESHOLD:
                self.alerted = False

            self.last_score = score

        if should_log_detect:
            ui.risk(score, cfg.ALERT_THRESHOLD, detect_short)
            extra = {"entropy_mode": entropy_mode} if entropy_mode else {}
            log_event("detect", file=name, risk_score=score, reason=detect_reason, **extra)

        if should_trigger_alert:
            # watchdog 메인 감시 스레드가 블로킹되지 않도록 범인 조회 + 경보 기록 +
            # 차단·복구 흐름 전체를 별도 Responder 백그라운드 스레드에서 처리한다.
            t = threading.Thread(
                target=self._handle_alert_async,
                args=(name, score, entropy_mode, alert_seq, related_paths, paths),
                daemon=True,
                name="AlertResponder",
            )
            self._alert_thread = t
            t.start()

    def _handle_alert_async(self, name, score, entropy_mode, alert_seq, related_paths, trigger_paths):
        """백그라운드 Responder 스레드에서 범인 식별(culprit.find) → 경보 기록 → 차단·복구 실행."""
        culprit = self.culprit.find(related_paths, trigger_paths)
        reason = f"위험 점수 {score} ≥ 임계값 {cfg.ALERT_THRESHOLD}"
        if entropy_mode:
            reason += f" [entropy_mode={entropy_mode}]"
        if culprit:
            reason += f" / 범인 추정: {culprit['name']} (PID {culprit['pid']}, {culprit['evidence']})"
        else:
            why = self.culprit.last_error or "최근 Windows 보안 기록에서 후보 프로세스를 찾지 못함"
            reason += f" / 범인 프로세스를 특정하지 못함 (원인: {why})"
        mode_note = f" · {entropy_mode}" if entropy_mode else ""
        if culprit:
            ui.event("alert", "경보", f"{score}점{mode_note} · 범인 {_culprit_label(culprit)}  (PID {culprit['pid']})")
        else:
            ui.event("alert", "경보", f"{score}점{mode_note} · 범인을 찾지 못함")
            ui.note(f"원인: {why}")
        alert_extra = {"entropy_mode": entropy_mode} if entropy_mode else {}
        log_event("alert", file=name, risk_score=score, reason=reason,
                  process=culprit["name"] if culprit else None,
                  pid=culprit["pid"] if culprit else None, **alert_extra)
        if self.on_alert:
            if getattr(self.on_alert, "_accepts_seq", False):
                self.on_alert(culprit, score, alert_seq)
            else:
                self.on_alert(culprit, score)


# ---------------------------------------------------------------------------
# 경보 이후의 대응: 차단 → 복원 → 검증
# ---------------------------------------------------------------------------
SIGNAL_LABELS = (("canary", "미끼"), ("entropy", "엔트로피"), ("ext", "확장자"), ("burst", "변경급증"))


def _jump_text(name, jump):
    mode = jump["mode"]
    before, after = jump["before"], jump["after"]
    if mode == ENTROPY_MODE_HEADER:
        return f"{name}  앞 4KB 헤더 암호화 의심 [{mode}] (엔트로피 {before:.1f} → {after:.1f})"
    return f"{name}  내용이 무작위로 바뀜 [{mode}] (엔트로피 {before:.1f} → {after:.1f})"


def _culprit_label(culprit):
    """범인 표시: 'python.exe · attack_sim.py' 처럼 실행한 스크립트까지 보여 준다."""
    tokens = culprit.get("cmdline", "").split()[1:]
    script = next((Path(t).name for t in tokens
                   if t.lower().endswith((".py", ".ps1", ".js", ".vbs", ".bat", ".cmd"))), None)
    return f"{culprit['name']} · {script}" if script else culprit["name"]


def is_admin():
    """현재 터미널이 관리자 권한으로 실행 중인지 확인한다."""
    import ctypes
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


ALERT_RETRY_COOLDOWN = 2.5   # 차단 실패 시 alerted 상태 자동 해제까지의 쿨다운(초)


def make_responder(blocker, get_handler, retry_cooldown=ALERT_RETRY_COOLDOWN):
    """
    경보가 뜨면 부를 함수를 만들어 돌려준다.

    왜 별도 스레드에서 처리하나?
      on_alert 는 watchdog 의 이벤트 처리 흐름 안에서 불린다. 거기서 복원까지 다 하면
      그동안 이벤트 처리가 멈춰 있다가, 복원이 끝난 뒤에 "복원 때 생긴 이벤트"가 한꺼번에
      들어와 공격으로 오인된다. 대응을 따로 돌리면 이벤트 처리는 계속되고,
      복원 중 이벤트는 paused 로 바로 버려진다.

    왜 차단에 성공했을 때만 복원하나?
      공격 프로세스가 살아 있는데 복원하면, 되돌린 파일을 곧바로 다시 암호화당한다.
      그래서 차단 실패 시에는 복원을 미루고, 쿨다운(retry_cooldown) 뒤 alerted 상태를 풀어
      후속 이벤트에서 재탐지·재차단을 시도할 수 있게 한다.
    """
    def respond(culprit, score, alert_seq=None):
        if not blocker.block(culprit, score):
            why = blocker.last_reason or ""
            for prefix in ("[연습 모드] ", "차단 실패: "):
                if why.startswith(prefix):
                    why = why[len(prefix):]
            if blocker.dry_run:
                ui.event("info", "연습 모드", why)
            else:
                ui.event("fail", "차단 실패", why)
                ui.note(f"자동 복원 보류 — {retry_cooldown:.1f}초 후 재시도 허용 (수동 복원: python main.py recover)")

            handler = get_handler()
            seq = alert_seq if alert_seq is not None else getattr(handler, "alert_seq", 0)

            def _release_alert():
                time.sleep(retry_cooldown)
                h = get_handler()
                if h is not None:
                    if hasattr(h, "release_alert_if_seq"):
                        h.release_alert_if_seq(seq)
                    elif not h.paused:
                        h.alerted = False

            threading.Thread(target=_release_alert, daemon=True, name="AlertCooldown").start()
            return
        ui.event("alert", "차단", blocker.last_reason or "")
        handler = get_handler()
        if hasattr(handler, "set_paused"):
            handler.set_paused(True)
        else:
            handler.paused = True
        try:
            restored, quarantined = restore_all(reason=f"차단 후 자동 복원 (위험 점수 {score})")
            ui.event("ok", "복원", f"{restored}개 복원 · {quarantined}개 격리")
            ui.verify_result(verify())
            # 복원으로 생긴 파일 이벤트가 watchdog 을 거쳐 도착할 때까지 잠깐 기다렸다가 버린다
            time.sleep(1.0)
        finally:
            handler.reset()
            if hasattr(handler, "set_paused"):
                handler.set_paused(False)
            else:
                handler.paused = False

    def on_alert(culprit, score, alert_seq=None):
        # _handle_alert_async 가 이미 Responder 백그라운드 스레드에서 호출하므로 바로 실행한다.
        respond(culprit, score, alert_seq=alert_seq)

    on_alert._accepts_seq = True
    return on_alert


# ---------------------------------------------------------------------------
# 실행부
# ---------------------------------------------------------------------------
def main(args):
    """현재 설정으로 Windows 파일 감사 기반 방어를 시작한다."""

    # 1) 코드 기본값 → 2) 설정 파일
    if args.config is not None:
        if not args.config.exists():
            ui.error(f"설정 파일이 없습니다: {args.config}")
            return 1
        config_used = args.config
    elif cfg.DEFAULT_CONFIG.exists():
        config_used = cfg.DEFAULT_CONFIG
    else:
        config_used = None
    if config_used:
        cfg.apply_config(config_used)

    # 3) 명령줄 옵션이 가장 우선
    if args.window is not None:
        cfg.WINDOW_SECONDS = args.window
    if args.quiet:
        cfg.LOG_MONITOR = False
    if args.dry_run:
        cfg.BLOCK_DRY_RUN = True

    if not cfg.WATCH_DIR.is_dir():
        ui.error(f"감시 폴더가 없습니다: {cfg.WATCH_DIR}", "먼저 python main.py setup 을 실행하세요.")
        return 1

    # 감시를 켜기 "전에" 백업부터 떠 둔다.
    # 감시보다 먼저 해야 하는 이유: 백업이 있어야 나중에 복구(recover)가 가능하고,
    # 백업하느라 파일을 읽는 동작이 탐지 엔진의 감시 이벤트에 섞이지도 않는다.
    backup_problem = None
    try:
        backup_status = f"백업 {create_snapshot()}개"
    except SuspiciousFolderError as exc:
        # 백업은 거부하지만 감시는 켠다. 공격이 아직 진행 중이라면 막아야 하기 때문이다.
        backup_status, backup_problem = "백업 거부", exc

    # timeout 을 짧게 줘야 공격 중에도 이벤트가 바로 도착한다 (config.OBSERVER_TIMEOUT 설명 참고)
    observer = Observer(timeout=cfg.OBSERVER_TIMEOUT)
    # recursive=True: test_files 안의 하위 폴더까지 감시.
    # 감시 범위는 WATCH_DIR 하나로 고정 — 다른 폴더는 절대 보지 않는다.
    # 차단 모듈 준비: 재실행 감시를 먼저 켜 두고, 경보가 뜨면 차단 → 복원 → 검증이 이어지게 연결
    blocker = Blocker()
    blocker.start_guard()
    handler = RansomEventHandler()
    handler.on_alert = make_responder(blocker, lambda: handler)
    observer.schedule(handler, str(cfg.WATCH_DIR), recursive=True)
    observer.start()

    config_name = config_used.name if config_used else "없음(코드 기본값)"
    admin = is_admin()
    # 시작 화면은 한 줄 요약. 세부 설정값은 log.jsonl 의 "감시 시작" 기록에 전부 남는다.
    ui.header("RansomGuard", [
        f"보호 폴더 {cfg.WATCH_DIR.name}", backup_status,
        f"관리자 {'예' if admin else '아니오'}", f"프로세스 출처 Windows 보안 {EVENT_ID}",
        f"경보 {cfg.ALERT_THRESHOLD}점 / {cfg.WINDOW_SECONDS}초", f"설정 {config_name}"])
    if backup_problem:
        ui.warn(f"백업 거부 — 보호 폴더가 이미 공격받은 흔적: {backup_problem}", backup_problem.kept)
    if not admin:
        warning = "프로세스 식별에 필요한 Windows 보안 로그를 읽으려면 관리자 터미널을 사용하세요."
        ui.warn(warning)
        log_event("monitor", reason=f"안내: {warning}")
    if cfg.BLOCK_DRY_RUN:
        ui.warn("연습 모드(--dry-run): 공격 프로세스를 죽이지 않고 기록만 합니다")
    ui.event("info", "감시 시작", "Ctrl+C 로 종료" + ("" if cfg.LOG_MONITOR else " · 파일 변화는 표시 안 함(--quiet)"))
    # 실제로 적용된 설정을 로그에 남긴다 → 나중에 log.jsonl 만 봐도 실험 조건을 알 수 있다
    log_event("monitor", reason=f"감시 시작 (설정 파일: {config_name})",
              settings=cfg.current_settings())

    exporter = None
    try:
        host_logs = getattr(args, "host_logs", None)
        if host_logs is not None:
            from .log_export import LogExporter

            ui.event("info", "호스트 로그 전송", str(host_logs))
            exporter = LogExporter(host_logs, cfg.LOG_FILE, cfg.BLOCKLIST_FILE, ui)
            exporter.start()
        # 감시는 observer 가 별도 스레드(동시에 도는 작업 흐름)에서 처리한다.
        # 메인 흐름은 프로그램이 꺼지지 않도록 그냥 기다리기만 한다.
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        ui.event("info", "감시 종료")
    finally:
        try:
            blocker.stop_guard()
            observer.stop()
            observer.join()
        finally:
            if exporter is not None:
                exporter.close()
