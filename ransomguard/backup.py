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
import re
import shutil
import subprocess
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

from . import config as cfg
from . import ui
from .logger import log_event

# Windows Everyone SID (언어 설정과 무관하게 모든 Windows 에서 동일하게 동작)
_EVERYONE_SID = "*S-1-1-0"

_EXPECTED_CANARY_ZIP_ENTRIES = frozenset({
    "[Content_Types].xml",
    "_rels/.rels",
    "xl/workbook.xml",
    "xl/_rels/workbook.xml.rels",
    "xl/worksheets/sheet1.xml",
})
_SHEET_RE = re.compile(
    r'^<\?xml version="1\.0" encoding="UTF-8" standalone="yes"\?>'
    r'<worksheet xmlns="http://schemas\.openxmlformats\.org/spreadsheetml/2006/main">'
    r'<sheetData>(.*)</sheetData></worksheet>$',
    re.DOTALL,
)


def _assert_in_vault(path):
    """
    icacls 대상 경로가 프로젝트 내부의 backup_vault/ 하위 경로인지 엄격히 검증한다.
    backup_vault 자체나 상위 폴더, 시스템 경로는 절대 허용하지 않는다.
    """
    base = cfg.BASE_DIR.resolve()
    vault = cfg.BACKUP_DIR.resolve()
    target = Path(path).resolve()
    if not vault.is_relative_to(base) or vault == base:
        raise RuntimeError(f"안전 원칙 위반: 허용되지 않은 백업 폴더 ({vault})")
    if not target.is_relative_to(vault) or target == vault:
        raise RuntimeError(f"안전 원칙 위반: backup_vault 하위 경로만 허용됩니다 ({target})")
    return target


def _run_icacls(target, extra_args):
    """검증된 backup_vault 하위 경로에 대해서만 Windows icacls 를 실행한다."""
    if os.name != "nt":
        return 0
    safe_target = _assert_in_vault(target)
    if not safe_target.exists():
        return 0
    cmd = ["icacls", str(safe_target), *extra_args]
    res = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(f"icacls 실패 ({safe_target.name}, code={res.returncode}): {detail}")
    return 0


def lock_vault():
    """
    backup_vault/snapshot 과 manifest.json 에 Windows ACL 쓰기·삭제 거부(DENY)를 설정해
    읽기 전용 불변(immutable) 상태로 잠근다. 복원(읽기)은 정상 허용된다.

    주의: icacls 의 단순 권한 'W' 에는 SYNCHRONIZE 비트가 포함되어 있어 /deny 에 쓰면
    동기 읽기(open 'rb')까지 막힌다. 따라서 SYNCHRONIZE 를 제외한 구체적 쓰기·삭제 권한
    (DE, DC, WD, AD, WEA, WA)만 명시적으로 거부한다.
    """
    _check_paths()
    locked = []
    if cfg.SNAPSHOT_DIR.exists():
        _run_icacls(cfg.SNAPSHOT_DIR, ["/deny", f"{_EVERYONE_SID}:(OI)(CI)(DE,DC,WD,AD,WEA,WA)", "/Q"])
        locked.append(str(cfg.SNAPSHOT_DIR.relative_to(cfg.BASE_DIR)))
    if cfg.MANIFEST_FILE.exists():
        _run_icacls(cfg.MANIFEST_FILE, ["/deny", f"{_EVERYONE_SID}:(DE,WD,AD,WEA,WA)", "/Q"])
        locked.append(str(cfg.MANIFEST_FILE.relative_to(cfg.BASE_DIR)))
    return locked


def unlock_vault():
    """
    backup_vault/snapshot, manifest.json (및 잔여 임시 폴더)의 쓰기·삭제 거부 ACL 을 해제한다.
    새 스냅샷 교체 또는 사용자의 수동 정리(python main.py vault-unlock)에 사용한다.
    """
    _check_paths()
    unlocked = []
    for d in (
        cfg.SNAPSHOT_DIR,
        cfg.BACKUP_DIR / "snapshot.tmp",
        cfg.BACKUP_DIR / "snapshot.old",
    ):
        if d.exists():
            _run_icacls(d, ["/remove:d", _EVERYONE_SID, "/T", "/Q"])
            unlocked.append(str(d.relative_to(cfg.BASE_DIR)))
    for f in (cfg.MANIFEST_FILE, cfg.BACKUP_DIR / "manifest.json.tmp"):
        if f.exists():
            _run_icacls(f, ["/remove:d", _EVERYONE_SID, "/Q"])
            unlocked.append(str(f.relative_to(cfg.BASE_DIR)))
    return unlocked


def test_vault_acl():
    """
    자가 레드티밍 테스트: 잠긴 backup_vault/snapshot 내 파일에 대해
    덮어쓰기 및 삭제를 시도해 OS 레벨 PermissionError(Access Denied) 차단을 검증한다.
    차단 시 log.jsonl 에 MITRE ATT&CK T1490 이벤트를 기록한다.
    """
    _check_paths()
    if not cfg.SNAPSHOT_DIR.is_dir():
        raise FileNotFoundError(f"백업 스냅샷이 없습니다: {cfg.SNAPSHOT_DIR} (먼저 python main.py backup)")

    sample = next((p for p in sorted(cfg.SNAPSHOT_DIR.rglob("*")) if p.is_file()), None)
    if sample is None:
        raise FileNotFoundError(f"백업 스냅샷에 파일이 없습니다: {cfg.SNAPSHOT_DIR}")

    # 테스트 전 불변 잠금 상태 보장
    lock_vault()
    rel_name = sample.relative_to(cfg.SNAPSHOT_DIR).as_posix()

    # 1) 덮어쓰기 공격 시도
    overwrite_blocked = False
    try:
        with open(sample, "r+b") as f:
            f.write(b"REDTEAM_OVERWRITE_TEST")
    except PermissionError:
        overwrite_blocked = True
        log_event(
            "backup",
            file=rel_name,
            risk_score=100,
            reason=f"백업 보호 차단(ACL): backup_vault/snapshot/{rel_name} 덮어쓰기 시도 거부됨 (PermissionError: Access Denied)",
            mitre_id="T1490",
            mitre_name="Inhibit System Recovery",
        )
        ui.event("ok", "ACL 차단", f"덮어쓰기 차단 성공 (PermissionError) - {rel_name} [T1490]")
    else:
        ui.event("fail", "ACL 실패", f"덮어쓰기가 차단되지 않았습니다 - {rel_name}")

    # 2) 삭제 공격 시도
    delete_blocked = False
    try:
        sample.unlink()
    except PermissionError:
        delete_blocked = True
        log_event(
            "backup",
            file=rel_name,
            risk_score=100,
            reason=f"백업 보호 차단(ACL): backup_vault/snapshot/{rel_name} 삭제 시도 거부됨 (PermissionError: Access Denied)",
            mitre_id="T1490",
            mitre_name="Inhibit System Recovery",
        )
        ui.event("ok", "ACL 차단", f"삭제 차단 성공 (PermissionError) - {rel_name} [T1490]")
    else:
        ui.event("fail", "ACL 실패", f"삭제가 차단되지 않았습니다 - {rel_name}")

    # 3) 읽기(복원) 가능 여부 확인
    readable = False
    try:
        _ = file_sha256(sample)
        readable = True
        ui.event("ok", "복원 가용성", f"잠금 상태에서 백업 파일 읽기 정상 확인 - {rel_name}")
    except OSError as exc:
        ui.event("fail", "읽기 실패", f"잠금 상태에서 읽기 실패: {exc}")

    return {
        "ok": overwrite_blocked and delete_blocked and readable,
        "target": rel_name,
        "overwrite_blocked": overwrite_blocked,
        "delete_blocked": delete_blocked,
        "readable": readable,
    }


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


def _is_valid_canary(path):
    """
    미끼 파일이 원본 그대로인지 엄격히 검증한다 (부분 수정 및 끝단 append 변조까지 차단).
      - OOXML(.xlsx) 미끼:
          1) PK\\x03\\x04 매직 바이트 + EOCD 뒤 잔여(append) 바이트 0개
          2) ZIP CRC-32 무결성 통과 + 정확히 5개의 예상 OOXML 엔트리만 존재
          3) sheet1.xml 의 모든 행이 원본 CANARY_CONTENT 로만 정확히 구성됨
      - 기존 평문 미끼(하위 호환): CANARY_CONTENT 반복 텍스트와 정확히 일치
    """
    try:
        raw = path.read_bytes()
    except OSError:
        return False

    if raw.startswith(b"PK\x03\x04"):
        # ZIP EOCD(End of Central Directory) 뒤에 덧붙인(append) 쓰레기 바이트 여부 확인
        eocd_pos = raw.rfind(b"PK\x05\x06")
        if eocd_pos < 0 or eocd_pos + 22 > len(raw):
            return False
        comment_len = int.from_bytes(raw[eocd_pos + 20:eocd_pos + 22], "little")
        if eocd_pos + 22 + comment_len != len(raw):
            return False

        try:
            with zipfile.ZipFile(path, "r") as zf:
                if zf.testzip() is not None:
                    return False
                names = set(zf.namelist())
                if names != _EXPECTED_CANARY_ZIP_ENTRIES:
                    return False
                sheet = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
        except (OSError, zipfile.BadZipFile, UnicodeDecodeError):
            return False

        m = _SHEET_RE.match(sheet)
        if not m:
            return False
        rows_xml = m.group(1)
        msg = escape(cfg.CANARY_CONTENT.strip())
        row_tpl = '<row r="{i}"><c r="A{i}" t="inlineStr"><is><t>{msg}</t></is></c></row>'
        row_count = rows_xml.count("<row r=")
        if row_count <= 0:
            return False
        expected_rows = "".join(row_tpl.format(i=i, msg=msg) for i in range(1, row_count + 1))
        return rows_xml == expected_rows

    try:
        text = raw.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        return False
    return bool(text) and text.replace(cfg.CANARY_CONTENT, "") == ""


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
        if not _is_valid_canary(p):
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
    tmp_dir = cfg.BACKUP_DIR / "snapshot.tmp"
    old_dir = cfg.BACKUP_DIR / "snapshot.old"
    manifest_tmp = cfg.BACKUP_DIR / "manifest.json.tmp"

    # 새 스냅샷을 만드는 동안에만 일시적으로 ACL 잠금을 해제하고, 끝나면 즉시 다시 잠근다
    unlock_vault()
    try:
        # 지난번에 중간에 멈춘 흔적이 있으면 정리 (backup_vault/ 안의 임시 폴더만 지운다)
        for leftover in (tmp_dir, old_dir):
            if leftover.exists():
                shutil.rmtree(leftover)
        manifest_tmp.unlink(missing_ok=True)

        # ① 임시 폴더에 통째로 복사.
        #    copy2 는 내용뿐 아니라 수정 시각 같은 정보(메타데이터)도 함께 복사한다.
        #    → 복원했을 때 파일이 "방금 만들어진 파일"이 아니라 원래 모습 그대로 돌아온다.
        shutil.copytree(cfg.WATCH_DIR, tmp_dir, copy_function=shutil.copy2)

        # ①-2 해시 목록(manifest) 작성: 백업 "당시"의 지문을 따로 적어 둔다.
        #   왜? 나중에 "복원한 파일 vs 백업 폴더 파일"만 비교하면, 백업 폴더 쪽이
        #   그사이 손상됐을 때 둘 다 망가졌는데도 "같다"고 통과해 버린다.
        #   백업 순간에 적어 둔 지문을 기준(정답지)으로 삼으면 원본·백업 둘 다 검사할 수 있다.
        #   경로는 "/" 로 적는다 → 운영체제가 달라도 같은 이름으로 읽힌다.
        files = {p.relative_to(tmp_dir).as_posix(): file_sha256(p)
                 for p in sorted(tmp_dir.rglob("*")) if p.is_file()}
        with manifest_tmp.open("w", encoding="utf-8") as f:
            json.dump({"source": cfg.WATCH_DIR.name, "files": files}, f,
                      ensure_ascii=False, indent=1)

        # ② 교체: 옛 백업을 잠깐 옆으로 치우고 → 새 백업을 제자리에 → 옛 백업 삭제.
        #    폴더 이름 바꾸기는 복사와 달리 순식간에 끝나므로 "반쯤 된 상태"가 생기지 않는다.
        if cfg.SNAPSHOT_DIR.exists():
            cfg.SNAPSHOT_DIR.rename(old_dir)
        tmp_dir.rename(cfg.SNAPSHOT_DIR)
        os.replace(manifest_tmp, cfg.MANIFEST_FILE)   # 해시 목록도 같은 방식으로 한 번에 교체
        if old_dir.exists():
            shutil.rmtree(old_dir)
    finally:
        lock_vault()

    count = len(files)
    log_event("backup", reason=f"초기 백업 완료 (ACL 불변 잠금 적용): {cfg.WATCH_DIR.name}/ → "
                               f"{cfg.BACKUP_DIR.name}/{cfg.SNAPSHOT_DIR.name}/",
              backed_up=count)
    return count
