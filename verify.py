"""
verify.py — 복원이 끝난 뒤 "피해 0"인지 SHA-256 해시로 검증한다

왜 해시로 검증하는가?
  - "복사 명령이 오류 없이 끝났다"는 것은 "내용이 원본과 같다"는 증거가 아니다.
    복원 도중 공격이 아직 덜 멈춰서 다시 덮어썼을 수도 있고, 복사가 일부만 됐을 수도 있다.
  - 파일 크기·수정 시각은 공격자가 쉽게 원래대로 맞춰 놓을 수 있어 믿을 수 없다.
  - SHA-256 해시(파일 내용의 지문)는 내용이 1비트만 달라도 완전히 달라진다.
    그래서 "모든 파일의 지문이 백업 당시와 같다" = "내용이 한 글자도 다르지 않다"를
    숫자로 증명할 수 있다. 눈으로 확인하는 게 아니라 기계적으로 증명하는 것이 핵심이다.

무엇과 비교하는가?
  백업 폴더의 파일이 아니라, 백업하던 순간에 적어 둔 해시 목록(manifest.json)과 비교한다.
  백업 폴더 파일과 비교하면, 백업 폴더 쪽이 손상됐을 때 "둘 다 망가졌는데 같다"고
  통과해 버리기 때문이다. 덤으로 백업 폴더 자체가 멀쩡한지도 같이 검사한다.

"피해 0" 판정 기준 (세 가지 모두 만족해야 한다):
  1) 백업에 있던 파일이 보호 폴더에 하나도 빠짐없이 있다        (missing 없음)
  2) 그 파일들의 해시가 백업 당시와 전부 같다                    (changed 없음)
  3) 백업에 없던 파일(랜섬노트, .locked 파일)이 남아 있지 않다    (extra 없음)

사용법:
  python verify.py      → 지금 상태를 검증하고 결과를 log.jsonl 에 남긴다
  (recover.py 는 복원이 끝나면 자동으로 이 검증을 실행한다)

안전 원칙: 이 모듈은 파일을 읽기만 한다. 아무것도 쓰거나 바꾸지 않는다 (로그 제외).
"""

import config as cfg
from backup import _check_paths, file_sha256, load_manifest
from logger import log_event


def verify():
    """
    보호 폴더를 백업 당시 해시와 비교한다.
    돌려주는 값: 검사 결과 dict (ok 가 True 면 피해 0)
    """
    _check_paths()
    if not cfg.MANIFEST_FILE.exists():
        raise FileNotFoundError(f"해시 목록이 없습니다: {cfg.MANIFEST_FILE} (먼저 backup.py 실행)")
    expected = load_manifest()   # {"회의록_001.txt": "ab12...", ...}

    current = {p.relative_to(cfg.WATCH_DIR).as_posix(): p
               for p in cfg.WATCH_DIR.rglob("*") if p.is_file()}

    missing = sorted(set(expected) - set(current))
    extra = sorted(set(current) - set(expected))
    changed = sorted(rel for rel in set(expected) & set(current)
                     if file_sha256(current[rel]) != expected[rel])

    # 백업 폴더 자체도 검사: 다음 공격 때 복원에 쓸 수 있는 상태인가?
    # (지금의 "피해 0" 판정에는 넣지 않는다. 보호 폴더가 멀쩡하면 지금 피해는 없기 때문.
    #  대신 경고로 따로 알려서 백업을 새로 뜨게 한다.)
    vault_bad = sorted(rel for rel, h in expected.items()
                       if not (cfg.SNAPSHOT_DIR / rel).is_file()
                       or file_sha256(cfg.SNAPSHOT_DIR / rel) != h)

    total = len(expected)
    bad = len(missing) + len(changed)
    ok = bad == 0 and not extra
    matched = total - bad

    if ok:
        reason = f"피해 0 검증 통과: {total}개 파일 SHA-256 전부 일치"
        risk = 0
    else:
        parts = []
        if changed:
            parts.append(f"내용 다름 {len(changed)}개({_preview(changed)})")
        if missing:
            parts.append(f"없어짐 {len(missing)}개({_preview(missing)})")
        if extra:
            parts.append(f"백업에 없던 파일 {len(extra)}개({_preview(extra)})")
        reason = f"피해 0 검증 실패: {total}개 중 {matched}개 일치, " + ", ".join(parts)
        # 위험 점수 = 망가진 파일 비율(0~100). 남은 파일만 있어도 0점이 되지 않게 최소 1점.
        risk = max(1, round(100 * (bad + len(extra)) / max(total, 1)))
    if vault_bad:
        reason += f" / 경고: 백업 폴더 손상 {len(vault_bad)}개({_preview(vault_bad)}), 백업을 새로 뜨세요"

    log_event("verify", risk_score=risk, reason=reason,
              total=total, matched=matched)
    return {"ok": ok, "total": total, "matched": matched, "changed": changed,
            "missing": missing, "extra": extra, "vault_bad": vault_bad, "reason": reason}


def _preview(names, limit=3):
    """로그가 너무 길어지지 않게 앞의 몇 개만 보여 준다."""
    shown = ", ".join(names[:limit])
    return shown + (f" 외 {len(names) - limit}개" if len(names) > limit else "")


if __name__ == "__main__":
    result = verify()
    print(("[검증 통과] " if result["ok"] else "[검증 실패] ") + result["reason"])
