"""
logger.py — 대시보드 팀원과 약속한 형식으로 log.jsonl 에 기록한다

탐지(detector)·차단(blocker)·복구(recover)가 모두 이 함수로 기록한다.
기록하는 곳이 한 곳이어야 형식이 어긋나지 않는다.

감사 로그 무결성(해시 체인)과 MITRE ATT&CK 자동 태깅도 이곳에서 일괄 처리한다.
"""

import hashlib
import json
import threading
from datetime import datetime
from pathlib import Path

from . import config as cfg

# 첫 번째 레코드의 prev_hash (제네시스 해시)
GENESIS_HASH = "0" * 64

# MITRE ATT&CK 기법 상수
MITRE_DATA_ENCRYPTED = ("T1486", "Data Encrypted for Impact")
MITRE_COMMAND_SCRIPT = ("T1059", "Command and Scripting Interpreter")
MITRE_INHIBIT_RECOVERY = ("T1490", "Inhibit System Recovery")

# 한 번에 한 줄씩만 쓰게 하는 자물쇠.
# 탐지 엔진은 파일 감시(watchdog)와 대응(차단·복원)을 서로 다른 스레드(동시에 도는 작업 흐름)에서
# 처리한다. 두 스레드가 같은 순간에 기록하면 Windows 에서는 한 줄이 다른 줄을 덮어써
# 반쯤 잘린 줄이 남는다 (시험 중 실제로 block 기록의 앞부분이 사라졌다).
# 잘린 줄은 JSON 으로 읽히지 않아 대시보드까지 깨지므로, 기록은 차례로 하나씩 한다.
_write_lock = threading.Lock()

# 직전 기록 캐시 (파일 경로·크기가 같으면 파일을 다시 읽지 않고 O(1)로 체인을 잇는다)
_cache_file = None
_cache_size = -1
_cache_hash = GENESIS_HASH


def _compute_record_hash(record):
    """record_hash 필드를 제외한 레코드를 정규 JSON 으로 직렬화해 SHA-256 해시를 계산한다."""
    payload = {k: v for k, v in record.items() if k != "record_hash"}
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _read_last_record_hash(log_path):
    """기존 log.jsonl 의 마지막 유효 JSON 줄에서 record_hash 를 읽는다. 없으면 GENESIS_HASH."""
    if not log_path.exists():
        return GENESIS_HASH
    try:
        lines = log_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return GENESIS_HASH
    for raw in reversed(lines):
        stripped = raw.strip()
        if not stripped:
            continue
        try:
            data = json.loads(stripped)
        except ValueError:
            continue
        if isinstance(data, dict):
            last_hash = data.get("record_hash")
            return last_hash if isinstance(last_hash, str) and last_hash else GENESIS_HASH
    return GENESIS_HASH


def _get_prev_hash(log_path):
    """호출 시점의 직전 record_hash 를 반환한다 (_write_lock 안에서 호출)."""
    global _cache_file, _cache_size, _cache_hash
    resolved = log_path.resolve()
    if not log_path.exists():
        _cache_file = resolved
        _cache_size = 0
        _cache_hash = GENESIS_HASH
        return GENESIS_HASH

    size = log_path.stat().st_size
    if size == 0:
        _cache_file = resolved
        _cache_size = 0
        _cache_hash = GENESIS_HASH
        return GENESIS_HASH

    if _cache_file == resolved and _cache_size == size:
        return _cache_hash

    last_hash = _read_last_record_hash(log_path)
    _cache_file = resolved
    _cache_size = size
    _cache_hash = last_hash
    return last_hash


def classify_mitre(event, reason="", risk_score=0):
    """
    이벤트 유형과 사유를 바탕으로 (mitre_id, mitre_name) 을 반환한다.
    해당하지 않는 일반 정보 로그는 (None, None) 을 반환한다.
    """
    reason_text = reason or ""

    # 1) 암호화 행위 경보 / 미끼 파일 변조
    if event in ("alert", "canary"):
        return MITRE_DATA_ENCRYPTED

    # 2) 프로세스 차단 / 재실행 차단 (사람의 수동 차단 해제·파일 읽기 경고는 제외)
    if event == "block":
        if "차단 해제" in reason_text or "읽을 수 없어" in reason_text:
            return (None, None)
        return MITRE_COMMAND_SCRIPT

    # 3) 백업 보호 거부 / 복구 관련 경보
    if event == "backup" and ("백업 거부" in reason_text or "거부" in reason_text):
        return MITRE_INHIBIT_RECOVERY
    if event == "verify" and (
        risk_score > 0 or "검증 실패" in reason_text or "백업 폴더 손상" in reason_text
    ):
        return MITRE_INHIBIT_RECOVERY
    if event in ("recover", "recover_start", "recover_done") and any(
        kw in reason_text for kw in ("경보", "경고", "실패", "손상", "거부")
    ):
        return MITRE_INHIBIT_RECOVERY

    return (None, None)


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
    global _cache_file, _cache_size, _cache_hash

    mitre_id, mitre_name = classify_mitre(event, reason=reason, risk_score=risk_score)
    record = {
        "time": datetime.now().isoformat(timespec="seconds"),  # ISO8601 형식
        "event": event,
        "file": file,
        "risk_score": risk_score,
        "reason": reason,
        **extra,
        "mitre_id": extra.get("mitre_id", mitre_id),
        "mitre_name": extra.get("mitre_name", mitre_name),
    }

    log_path = Path(cfg.LOG_FILE)
    with _write_lock:
        record["prev_hash"] = _get_prev_hash(log_path)
        record["record_hash"] = _compute_record_hash(record)
        # ensure_ascii=False: 한글 파일명이 \uXXXX 로 깨지지 않고 그대로 저장됨
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with log_path.open("a", encoding="utf-8") as f:
            f.write(line)
        _cache_file = log_path.resolve()
        _cache_size = log_path.stat().st_size
        _cache_hash = record["record_hash"]


def verify_log_chain(log_path=None):
    """
    log.jsonl 전체를 처음부터 읽어 해시 체인 무결성을 검증한다.

    반환 형식:
      {
          "ok": bool,                  # 정상 여부
          "total": int,                # 검사된 레코드 수
          "tampered_line": int | None, # 최초 변조 라인 번호 (1부터 시작), 정상이면 None
          "reason": str,               # 검증 결과 설명
      }
    """
    path = Path(cfg.LOG_FILE if log_path is None else log_path)
    if not path.exists():
        raise FileNotFoundError(f"로그 파일이 없습니다: {path}")

    expected_prev = GENESIS_HASH
    total = 0

    with path.open("r", encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            if not raw.strip():
                continue
            try:
                record = json.loads(raw)
            except ValueError as exc:
                return {
                    "ok": False,
                    "total": total,
                    "tampered_line": lineno,
                    "reason": f"JSON 형식 손상 ({exc})",
                }
            if not isinstance(record, dict):
                return {
                    "ok": False,
                    "total": total,
                    "tampered_line": lineno,
                    "reason": "JSON 객체가 아닌 레코드",
                }

            prev_hash = record.get("prev_hash")
            record_hash = record.get("record_hash")
            if not isinstance(prev_hash, str) or not isinstance(record_hash, str):
                return {
                    "ok": False,
                    "total": total,
                    "tampered_line": lineno,
                    "reason": "해시 필드(prev_hash 또는 record_hash) 누락",
                }

            if prev_hash != expected_prev:
                return {
                    "ok": False,
                    "total": total,
                    "tampered_line": lineno,
                    "reason": "prev_hash 불일치 (이전 레코드와 체인이 끊김)",
                }

            recomputed = _compute_record_hash(record)
            if record_hash != recomputed:
                return {
                    "ok": False,
                    "total": total,
                    "tampered_line": lineno,
                    "reason": "record_hash 불일치 (레코드 내용 변조 감지)",
                }

            expected_prev = record_hash
            total += 1

    return {
        "ok": True,
        "total": total,
        "tampered_line": None,
        "reason": f"총 {total}개 레코드의 해시 체인이 모두 일치합니다",
    }
