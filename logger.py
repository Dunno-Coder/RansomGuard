"""
logger.py — 대시보드 팀원과 약속한 형식으로 log.jsonl 에 기록한다

탐지(detector)·차단(blocker)·복구(recover)가 모두 이 함수로 기록한다.
기록하는 곳이 한 곳이어야 형식이 어긋나지 않는다.
"""

import json
from datetime import datetime

import config as cfg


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
    with cfg.LOG_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
