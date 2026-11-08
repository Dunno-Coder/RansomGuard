"""
recover.py — 공격을 막은 뒤, 망가진 파일을 백업(backup_vault/snapshot/)에서 되돌린다

이건 "복호화(암호 풀기)"가 아니다.
  공격자가 건 암호를 푸는 대신, 공격 전에 떠 둔 백업본을 원래 자리에 다시 복사한다.
  그래서 암호학이 전혀 필요 없고, 어떤 종류의 랜섬웨어든 같은 방법으로 되돌릴 수 있다.

복원 방식 두 가지:
  1) 선택 복원 (restore_files)
     탐지 엔진이 "이 파일들이 망가졌다"고 목록을 주면 그 파일만 되돌린다.
     장점: 빠르고, 공격과 무관한 파일(공격 이후 사람이 정상적으로 고친 파일)은 건드리지 않는다.
     단점: 탐지 엔진이 놓친 파일은 그대로 남는다.
  2) 전체 복원 (restore_all)
     보호 폴더 전체를 백업과 똑같은 상태로 맞춘다.
     장점: 탐지 엔진이 놓친 파일까지 빠짐없이 되돌린다.
     단점: 백업 이후에 정상적으로 바뀐 내용도 백업 시점으로 돌아간다.
  → 평소엔 선택 복원, 피해 범위가 불확실하면 전체 복원을 쓰는 식으로 상황에 따라 고른다.

공격이 남긴 "백업에 없는 파일"(.locked 로 이름이 바뀐 파일, 랜섬노트 등)은 어떻게 하나?
  지우지 않고 backup_vault/quarantine/<시각>/ 으로 "옮겨서 격리"한다.
  - 이 모듈은 파괴 기능을 갖지 않는다는 원칙을 지키기 위해서다.
  - 혹시 그게 공격 파일이 아니라 사람이 백업 이후에 새로 만든 정상 파일이어도 잃지 않는다.
  - 나중에 분석(어떤 랜섬노트였나)할 증거로도 남는다.

사용법:
  python recover.py                       → 전체 복원
  python recover.py --files 회의록_001.txt 메모_004.txt.locked
                                          → 목록에 있는 파일만 복원

안전 원칙:
  - 읽는 곳은 backup_vault/, 쓰는 곳은 test_files/ 와 backup_vault/quarantine/ 뿐이다.
  - 파일을 복사하거나 옮길 뿐, 지우거나 암호화하지 않는다.
"""

import argparse
import shutil
from datetime import datetime
from pathlib import Path

import config as cfg
from backup import _check_paths, file_sha256, load_manifest
from logger import log_event
from verify import verify

QUARANTINE_DIR = cfg.BACKUP_DIR / "quarantine"


def _relative_files(root):
    """root 폴더 안의 모든 파일을 root 기준 상대 경로로 돌려준다. 예: {'회의록_001.txt', ...}"""
    return {p.relative_to(root) for p in root.rglob("*") if p.is_file()}


def _safe_target(rel):
    """
    보호 폴더 안의 경로인지 확인하고, 실제 경로를 돌려준다.

    왜 필요한가?
      목록으로 받은 이름에 "../config.py" 같은 값이 섞이면 test_files 바깥 파일을
      덮어쓰게 된다(경로 조작). 목록은 바깥에서 들어오는 값이므로 그대로 믿지 않는다.
    """
    target = (cfg.WATCH_DIR / rel).resolve()
    if not target.is_relative_to(cfg.WATCH_DIR.resolve()):
        raise ValueError(f"보호 폴더 바깥 경로는 복원하지 않습니다: {rel}")
    return target


def _find_original(rel, backed_up):
    """
    망가진 파일 이름으로 백업 속 원본 이름을 찾는다.

    랜섬웨어는 보통 '회의록_001.txt' → '회의록_001.txt.locked' 처럼 확장자를 덧붙인다.
    탐지 엔진은 바뀐 이름을 보고하므로, 백업에 그 이름이 없으면 뒤의 확장자를 하나씩
    떼어 보며 원래 이름을 찾는다. 끝까지 못 찾으면 None (백업에 없던 파일).
    """
    candidate = Path(rel)
    while True:
        if candidate in backed_up:
            return candidate
        if not candidate.suffix:
            return None
        candidate = candidate.with_suffix("")   # 마지막 확장자 하나 떼기


def _restore_one(rel, count):
    """백업본 한 개를 보호 폴더의 원래 자리로 복사하고 로그를 남긴다."""
    target = _safe_target(rel)
    target.parent.mkdir(parents=True, exist_ok=True)
    # copy2: 내용 + 수정 시각까지 백업 당시 그대로 되돌린다
    shutil.copy2(cfg.SNAPSHOT_DIR / rel, target)
    log_event("recover", file=str(rel), restored=count)


class _Quarantine:
    """백업에 없는 파일을 지우지 않고 격리 폴더로 옮긴다. 폴더는 처음 필요할 때 만든다."""

    def __init__(self):
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.dir = QUARANTINE_DIR / stamp
        self.count = 0

    def move(self, rel):
        src = _safe_target(rel)
        dest = self.dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(src, dest)
        self.count += 1


def _begin(reason):
    """복원 전에 공통으로 확인할 것: 경로 원칙, 백업 존재 여부."""
    _check_paths()
    if not cfg.SNAPSHOT_DIR.exists():
        # 백업이 없으면 되돌릴 기준이 없다. 억지로 진행하지 않고 멈춘다.
        raise FileNotFoundError(f"백업이 없습니다: {cfg.SNAPSHOT_DIR} (먼저 backup.py 실행)")
    if not cfg.MANIFEST_FILE.exists():
        raise FileNotFoundError(f"해시 목록이 없습니다: {cfg.MANIFEST_FILE} (backup.py 를 다시 실행)")
    cfg.WATCH_DIR.mkdir(exist_ok=True)   # 공격으로 폴더째 사라졌어도 다시 만든다
    log_event("recover_start", reason=reason)
    return _relative_files(cfg.SNAPSHOT_DIR)


def restore_files(names, reason="탐지 엔진이 보고한 파일만 복원"):
    """
    [선택 복원] names 에 있는 파일만 백업에서 되돌린다.
    names: 보호 폴더 기준 파일 이름(상대 경로) 목록. 바뀐 이름(.locked)이어도 된다.
    돌려주는 값: 복원한 파일 개수
    """
    # 같은 이름이 여러 번 와도 한 번만 처리
    rels = [Path(n) for n in dict.fromkeys(names)]
    # 시작하기 "전에" 목록 전체를 검사한다. 중간에 이상한 경로를 만나 멈추면
    # 앞의 파일만 복원된 어중간한 상태 + "끝(recover_done)" 없는 로그가 남기 때문이다.
    for rel in rels:
        _safe_target(rel)

    backed_up = _begin(reason)
    quarantine = _Quarantine()
    restored = 0
    skipped = []

    for rel in rels:
        name = str(rel)
        original = _find_original(rel, backed_up)
        if original is None:
            skipped.append(name)                # 백업에 없던 파일은 되돌릴 원본이 없다
            continue
        # 이름이 바뀐 사본(.locked)이 남아 있으면 격리 (원본 자리는 아래에서 복원)
        if rel != original and _safe_target(rel).exists():
            quarantine.move(rel)
        restored += 1
        _restore_one(original, restored)

    reason_done = f"선택 복원 완료: {restored}개 복원"
    if quarantine.count:
        reason_done += f", 바뀐 이름의 파일 {quarantine.count}개 격리({quarantine.dir.name})"
    if skipped:
        reason_done += f", 백업에 없어 건너뜀: {', '.join(skipped)}"
    log_event("recover_done", restored=restored, reason=reason_done)
    return restored


def restore_all(reason="보호 폴더 전체를 백업 시점으로 복원"):
    """
    [전체 복원] 보호 폴더를 백업과 똑같은 상태로 맞춘다.
      - 백업에 있는 파일: 내용이 다르거나 없어졌으면 백업본으로 되돌린다
      - 백업에 없는 파일: 격리 폴더로 옮긴다 (지우지 않음)
    돌려주는 값: 복원한 파일 개수
    """
    backed_up = _begin(reason)
    expected = load_manifest()          # 백업 당시 해시 (verify.py 와 같은 기준)
    current = _relative_files(cfg.WATCH_DIR)
    quarantine = _Quarantine()

    # 1) 백업에 없는 파일부터 치운다 (.locked 파일, 랜섬노트 등)
    for rel in sorted(current - backed_up):
        quarantine.move(rel)

    # 2) 백업에 있는 파일 중 "망가졌거나 사라진" 것만 되돌린다.
    #    멀쩡한 파일까지 다 덮어쓰면 복원 개수가 부풀어 피해 규모를 알 수 없게 되므로,
    #    백업 당시 해시와 비교해서 다른 것만 복사한다.
    restored = 0
    for rel in sorted(backed_up):
        target = cfg.WATCH_DIR / rel
        if target.is_file() and file_sha256(target) == expected.get(rel.as_posix()):
            continue
        restored += 1
        _restore_one(rel, restored)

    reason_done = f"전체 복원 완료: {restored}개 복원, 백업에 없던 파일 {quarantine.count}개 격리"
    if quarantine.count:
        reason_done += f"({quarantine.dir.name})"
    log_event("recover_done", restored=restored, reason=reason_done)
    return restored


def main():
    parser = argparse.ArgumentParser(description="백업에서 보호 폴더 복원")
    parser.add_argument("--files", nargs="+", metavar="이름",
                        help="이 파일들만 복원 (생략하면 전체 복원)")
    args = parser.parse_args()

    if args.files:
        n = restore_files(args.files)
        print(f"[복원] 선택 복원: {n}개 파일을 되돌렸습니다.")
    else:
        n = restore_all()
        print(f"[복원] 전체 복원: {n}개 파일을 되돌렸습니다.")

    # 복원했다고 끝이 아니다: "정말 원래대로 돌아왔는가"를 해시로 증명해야 끝난다
    result = verify()
    print(("[검증 통과] " if result["ok"] else "[검증 실패] ") + result["reason"])
    print("자세한 내용은 log.jsonl 의 recover_* / verify 기록을 보세요.")


if __name__ == "__main__":
    main()
