"""
benign_sim.py - 오탐(FPR) 측정용 정상 대량 작업 시뮬레이터

실제 업무 환경에서 흔히 발생하는 대량 파일 작업을 test_files/ 내부에서만 재현한다.
  1) bulk_copy   : 다수 파일 대량 복사/이동 (변경 급증 유발)
  2) bulk_zip    : 다수 파일을 ZIP으로 압축 (변경 급증 + 고엔트로피 파일 생성 유발)
  3) bulk_rename : 정상 확장자 일괄 변경 (.txt -> .bak 등, 변경 급증 + 확장자 변경 유발)

안전 원칙:
  - 오직 이 프로젝트의 ./test_files/ 안에서만 동작한다. 다른 경로는 받지 않는다.
  - 미끼 파일(CANARY_NAMES)은 일반 사용자 작업 시뮬레이션에서 건드리지 않는다.
"""

import argparse
import shutil
import time
import zipfile
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
TARGET = BASE_DIR / "test_files"
CANARY_NAMES = {"!000_가짜_고객명단.xlsx", "힣_가짜_급여대장.xlsx"}

DEFAULT_COUNT = 50
DEFAULT_DELAY = 0.005


def _normal_files(limit):
    """test_files/ 안의 일반 파일(.txt 등, 미끼 제외)을 이름순으로 최대 limit개 반환한다."""
    files = [
        p for p in sorted(TARGET.iterdir())
        if p.is_file() and p.name not in CANARY_NAMES
    ]
    return files[:limit]


def bulk_copy(count=DEFAULT_COUNT, delay=DEFAULT_DELAY):
    """1) 다수 파일 대량 복사/이동 (test_files/copied_batch/ 내부로만 수행)."""
    files = _normal_files(count)
    copy_dir = TARGET / "copied_batch"
    moved_dir = TARGET / "moved_batch"
    copy_dir.mkdir(exist_ok=True)
    moved_dir.mkdir(exist_ok=True)

    done = 0
    for idx, src in enumerate(files):
        dst = copy_dir / src.name
        shutil.copy2(src, dst)
        # 일부 복사본은 하위 폴더로 이동해 복사+이동 패턴을 함께 재현
        if idx % 3 == 0:
            shutil.move(str(dst), str(moved_dir / src.name))
        done += 1
        if delay > 0:
            time.sleep(delay)
    return done


def bulk_zip(count=DEFAULT_COUNT, delay=DEFAULT_DELAY):
    """
    2) 다수 파일을 ZIP(DEFLATE)으로 압축 생성한 뒤, 생성된 .zip 아카이브를
    재열기·갱신(append)하여 고엔트로피(H≈7.5~7.9) 파일에 대한 수정 이벤트와
    엔트로피 변화량(ΔH≈0) 판정 경로가 실제로 실행되도록 한다.
    """
    files = _normal_files(count)
    # 5개씩 묶어 압축해 각 .zip 파일이 ENTROPY_MIN_BYTES(512B) 이상의 고엔트로피 아카이브가 되도록 함
    chunk_size = 5
    created_zips = []
    done = 0

    # 1단계: 새 .zip 아카이브 생성 (탐지 엔진이 기준선 H≈7.5~7.9 로 등록)
    for idx in range(0, len(files), chunk_size):
        batch = files[idx:idx + chunk_size]
        if not batch:
            continue
        zip_path = TARGET / f"archive_batch_{idx // chunk_size + 1:03d}.zip"
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            for src in batch:
                zf.write(src, arcname=src.name)
            # DEFLATE 압축 데이터가 충분한 크기를 갖도록 고유 텍스트 엔트리 추가
            zf.writestr(f"summary_{idx}.txt", f"Archive batch {idx} / {len(batch)} files\n" * 60)
        created_zips.append((zip_path, batch))
        done += 1
        if delay > 0:
            time.sleep(delay)

    # watchdog 이 생성 이벤트를 받아 .zip 기준선을 등록할 시간 확보
    time.sleep(max(0.05, delay * 2))

    # 2단계: 기존 .zip 아카이브를 수정·갱신 (기준선 대비 ΔH≈0 이므로 오탐이 0으로 억제됨을 검증)
    for idx, (zip_path, batch) in enumerate(created_zips):
        if not zip_path.is_file():
            continue
        with zipfile.ZipFile(zip_path, "a", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            zf.writestr(f"update_{idx}.txt", f"Updated archive batch {idx} ({len(batch)} files)\n" * 60)
        done += 1
        if delay > 0:
            time.sleep(delay)

    return done


def bulk_rename(count=DEFAULT_COUNT, delay=DEFAULT_DELAY):
    """3) 정상 확장자 일괄 변경 (.txt -> .bak)."""
    files = [p for p in _normal_files(count) if p.suffix.lower() == ".txt"]
    done = 0
    for src in files:
        dst = src.with_suffix(".bak")
        src.rename(dst)
        done += 1
        if delay > 0:
            time.sleep(delay)
    return done


MODES = {
    "bulk_copy": bulk_copy,
    "bulk_zip": bulk_zip,
    "bulk_rename": bulk_rename,
}


def main(mode, count=DEFAULT_COUNT, delay=DEFAULT_DELAY):
    if not TARGET.is_dir():
        print(f"대상 폴더가 없습니다: {TARGET} (먼저 python main.py setup)")
        return 0
    if mode not in MODES:
        raise ValueError(f"알 수 없는 모드: {mode} (가능: {', '.join(MODES)})")
    done = MODES[mode](count=count, delay=delay)
    print(f"[정상 작업:{mode}] 완료 ({done}건 처리)")
    return done


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="정상 대량 작업 시뮬레이터 (test_files 전용)")
    parser.add_argument("mode", choices=sorted(MODES), help="실행할 정상 작업 종류")
    parser.add_argument("--count", type=int, default=DEFAULT_COUNT,
                        help=f"처리할 대상 파일 수 (기본 {DEFAULT_COUNT})")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY,
                        help=f"작업 간 지연 시간(초), 기본 {DEFAULT_DELAY}")
    args = parser.parse_args()
    main(args.mode, count=args.count, delay=args.delay)
