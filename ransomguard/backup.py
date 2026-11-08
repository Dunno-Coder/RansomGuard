"""
backup.py — 보호 폴더(test_files/)를 백업 보관소(backup_vault/)에 통째로 복사한다

왜 방어 시스템이 직접 백업하는가?
  중소기업은 보안 담당자도, 정기 백업 체계도 없는 경우가 많다.
  "기업이 백업을 해 두었겠지"라고 가정하면, 탐지·차단에 성공해도
  이미 암호화된 몇 개 파일은 되살릴 방법이 없다.
  그래서 탐지 엔진이 켜지는 순간 이 모듈이 스냅샷(그 순간의 사진처럼
  찍어 둔 복사본)을 직접 떠 둔다. 백업은 기업의 숙제가 아니라 우리 제품의 기능이다.

왜 백업을 감시 폴더 "바깥"에 두는가? (격리)
  랜섬웨어는 보통 폴더를 하위 폴더까지 훑으며 보이는 파일을 전부 암호화한다.
  백업이 test_files/backup/ 처럼 공격 대상 폴더 안에 있으면 원본과 함께 암호화된다.
  그래서 공격 대상과 분리된 별도 위치(backup_vault/)에 둔다.
  (실제 제품이라면 다른 드라이브·네트워크 저장소·쓰기 금지 저장소처럼 더 멀리 떼어 놓는다.
   이 프로젝트에서는 안전 원칙상 프로젝트 폴더 안에서만 움직이므로 "형제 폴더"로 격리했다.)

사용법:
  python main.py backup   → 지금 test_files/ 를 backup_vault/snapshot/ 에 백업
  (python main.py run 으로 방어를 켜면 감시를 시작하기 전에 자동으로 한 번 실행된다)

안전 원칙:
  - 읽는 곳은 test_files/, 쓰는 곳은 backup_vault/ 뿐이다. 다른 경로는 건드리지 않는다.
  - 파일을 복사만 한다. 원본(test_files/)은 절대 수정·삭제하지 않는다.
"""

import hashlib
import json
import os
import shutil

from . import config as cfg
from .logger import log_event

# 백업을 만드는 도중에 쓰는 임시 폴더 / 교체할 때 잠깐 옛 백업을 옮겨 두는 폴더
_TMP_DIR = cfg.BACKUP_DIR / "snapshot.tmp"
_OLD_DIR = cfg.BACKUP_DIR / "snapshot.old"
_MANIFEST_TMP = cfg.BACKUP_DIR / "manifest.json.tmp"


def file_sha256(path):
    """
    파일의 SHA-256 해시를 16진수 문자열로 돌려준다.

    해시란? 파일 내용을 넣으면 64글자짜리 "지문"이 나오는 계산이다.
      - 내용이 1비트만 달라도 지문이 완전히 달라진다.
      - 서로 다른 두 내용이 같은 지문을 가질 확률은 사실상 0이다.
      → 그래서 "지문이 같다 = 내용이 완전히 같다"로 볼 수 있다.

    왜 한 번에 다 읽지 않고 1MB씩 나눠 읽는가?
      수 GB짜리 파일도 메모리를 조금만 쓰고 계산하기 위해서다.
    """
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest():
    """manifest.json 을 읽어 {상대 경로(문자열, / 구분): 해시} 로 돌려준다."""
    with cfg.MANIFEST_FILE.open(encoding="utf-8") as f:
        return json.load(f)["files"]


def _check_paths():
    """
    경로가 안전 원칙을 지키는지 확인한다. 하나라도 어긋나면 아무것도 하지 않고 멈춘다.

    왜 굳이 검사하는가?
      나중에 누가 config.py 의 경로를 잘못 바꿔도(예: 백업 폴더를 test_files 안으로)
      조용히 "격리되지 않은 백업"이 만들어지는 일을 막기 위해서다.
    """
    base = cfg.BASE_DIR.resolve()
    src = cfg.WATCH_DIR.resolve()
    vault = cfg.BACKUP_DIR.resolve()

    # 둘 다 프로젝트 폴더 안에 있어야 한다
    for p in (src, vault):
        if not p.is_relative_to(base):
            raise RuntimeError(f"프로젝트 폴더 바깥 경로는 쓰지 않습니다: {p}")
    # 백업이 보호 폴더 안에 있으면 격리가 아니다 (또 그 반대도 안 된다)
    if vault.is_relative_to(src) or src.is_relative_to(vault):
        raise RuntimeError(f"백업 폴더와 보호 폴더가 겹칩니다: {src} / {vault}")


class SuspiciousFolderError(Exception):
    """보호 폴더가 이미 공격받은 것으로 보여 백업을 거부했을 때."""

    def __init__(self, problems, kept):
        super().__init__("; ".join(problems))
        self.problems = problems
        self.kept = kept


def folder_problems():
    """
    보호 폴더에서 "이미 공격받았다"는 흔적을 찾는다. 없으면 빈 목록.

    무엇을 보나? 정상이라면 절대 생기지 않는 것 두 가지만 본다.
      1) 미끼 파일이 없어졌거나 내용이 바뀌었다
         미끼 파일 내용은 우리가 직접 만든 것이라 정확히 안다. 사람은 미끼를 건드릴 이유가 없다.
      2) 알려진 랜섬웨어 확장자(.locked 등) 파일이 있다
    일반 문서가 바뀐 것은 보지 않는다. 사람이 평소에 문서를 고치는 것과 구별할 수 없기 때문이다.
    """
    problems = []
    for name in cfg.CANARY_NAMES:
        p = cfg.WATCH_DIR / name
        if not p.is_file():
            problems.append(f"미끼 파일 없음: {name}")
            continue
        try:
            # Windows 는 텍스트 파일의 줄바꿈을 \r\n 으로 저장하므로 \n 으로 맞춘 뒤 비교한다
            text = p.read_bytes().decode("utf-8").replace("\r\n", "\n")
        except (OSError, UnicodeDecodeError):
            text = None
        # 미끼 파일은 CANARY_CONTENT 를 여러 번 반복한 내용이다
        if not text or text.replace(cfg.CANARY_CONTENT, "") != "":
            problems.append(f"미끼 파일 내용 변경: {name}")
    ransom = [p.name for p in cfg.WATCH_DIR.rglob("*")
              if p.is_file() and p.suffix.lower() in cfg.KNOWN_RANSOM_EXTS]
    if ransom:
        problems.append(f"랜섬웨어 확장자 파일 {len(ransom)}개 (예: {ransom[0]})")
    return problems


def create_snapshot():
    """
    test_files/ 전체를 backup_vault/snapshot/ 에 복사한다.
    복사한 파일 개수를 돌려준다.

    왜 바로 snapshot/ 에 쓰지 않고 임시 폴더를 거치는가?
      복사 도중에 프로그램이 꺼지거나 오류가 나면, 바로 덮어쓰는 방식은
      "옛 백업은 지워졌고 새 백업은 반쯤만 있는" 최악의 상태를 남긴다.
      그래서 ① 임시 폴더에 끝까지 다 복사한 뒤 ② 다 됐을 때만 이름을 바꿔 교체한다.
      이렇게 하면 snapshot/ 은 언제나 "완전한 백업" 이거나 "예전의 완전한 백업" 둘 중 하나다.
    """
    _check_paths()
    if not cfg.WATCH_DIR.exists():
        raise FileNotFoundError(f"보호 폴더가 없습니다: {cfg.WATCH_DIR}")

    # ⓪ 백업하기 전에 보호 폴더가 멀쩡한지 먼저 본다.
    #    이미 공격받은 상태를 백업하면, 망가진 파일이 "정답"으로 저장되고
    #    예전의 깨끗한 백업까지 덮어써 복구 수단을 잃는다. (실제로 시험 중에 겪은 일)
    problems = folder_problems()
    if problems:
        kept = "이전 백업을 그대로 유지" if cfg.SNAPSHOT_DIR.exists() else "보관된 백업 없음"
        log_event("backup", reason=f"백업 거부: 보호 폴더가 이미 공격받은 흔적 "
                                   f"({'; '.join(problems)}) → {kept}", backed_up=0)
        raise SuspiciousFolderError(problems, kept)

    cfg.BACKUP_DIR.mkdir(exist_ok=True)
    # 지난번에 중간에 멈춘 흔적이 있으면 정리 (backup_vault/ 안의 임시 폴더만 지운다)
    for leftover in (_TMP_DIR, _OLD_DIR):
        if leftover.exists():
            shutil.rmtree(leftover)
    _MANIFEST_TMP.unlink(missing_ok=True)

    # ① 임시 폴더에 통째로 복사.
    #    copy2 는 내용뿐 아니라 수정 시각 같은 정보(메타데이터)도 함께 복사한다.
    #    → 복원했을 때 파일이 "방금 만들어진 파일"이 아니라 원래 모습 그대로 돌아온다.
    shutil.copytree(cfg.WATCH_DIR, _TMP_DIR, copy_function=shutil.copy2)

    # ①-2 해시 목록(manifest) 작성: 백업 "당시"의 지문을 따로 적어 둔다.
    #   왜? 나중에 "복원한 파일 vs 백업 폴더 파일"만 비교하면, 백업 폴더 쪽이
    #   그사이 손상됐을 때 둘 다 망가졌는데도 "같다"고 통과해 버린다.
    #   백업 순간에 적어 둔 지문을 기준(정답지)으로 삼으면 원본·백업 둘 다 검사할 수 있다.
    #   경로는 "/" 로 적는다 → 운영체제가 달라도 같은 이름으로 읽힌다.
    files = {p.relative_to(_TMP_DIR).as_posix(): file_sha256(p)
             for p in sorted(_TMP_DIR.rglob("*")) if p.is_file()}
    with _MANIFEST_TMP.open("w", encoding="utf-8") as f:
        json.dump({"source": cfg.WATCH_DIR.name, "files": files}, f,
                  ensure_ascii=False, indent=1)

    # ② 교체: 옛 백업을 잠깐 옆으로 치우고 → 새 백업을 제자리에 → 옛 백업 삭제.
    #    폴더 이름 바꾸기는 복사와 달리 순식간에 끝나므로 "반쯤 된 상태"가 생기지 않는다.
    if cfg.SNAPSHOT_DIR.exists():
        cfg.SNAPSHOT_DIR.rename(_OLD_DIR)
    _TMP_DIR.rename(cfg.SNAPSHOT_DIR)
    os.replace(_MANIFEST_TMP, cfg.MANIFEST_FILE)   # 해시 목록도 같은 방식으로 한 번에 교체
    if _OLD_DIR.exists():
        shutil.rmtree(_OLD_DIR)

    count = len(files)
    log_event("backup", reason=f"초기 백업 완료: {cfg.WATCH_DIR.name}/ → "
                               f"{cfg.BACKUP_DIR.name}/{cfg.SNAPSHOT_DIR.name}/",
              backed_up=count)
    return count
