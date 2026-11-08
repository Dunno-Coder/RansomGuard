"""
setup_test_files.py — 테스트용 더미 파일을 만든다.

왜 필요한가?
  부하 생성기(load_gen.py)를 돌리면 test_files/ 안의 파일이 덮어써진다.
  실험을 몇 번이고 반복하려면 "깨끗한 초기 상태"를 언제든 다시 만들 수
  있어야 한다. 이 스크립트가 그 역할을 한다.

사용법:
  python setup_test_files.py              → 더미 파일 100개 (개발·기능 확인용)
  python setup_test_files.py --count 1000 → 더미 파일 1000개 (최종 측정용)

안전 원칙:
  이 스크립트는 오직 ./test_files/ 폴더 안에서만 파일을 지우고 만든다.
"""

import argparse
import shutil
from pathlib import Path

# 이 스크립트가 있는 폴더 기준으로 test_files 경로를 잡는다.
# (어느 위치에서 실행하든 항상 같은 폴더를 가리키게 하기 위함)
BASE_DIR = Path(__file__).resolve().parent
TEST_DIR = BASE_DIR / "test_files"

# 기본 더미 파일 개수.
DEFAULT_COUNT = 100

# 평범한 업무 문서처럼 보이는 문서 종류 (이름 접두어, 내용).
# 개수만큼 이 종류들을 돌아가며 쓴다: 회의록_001, 견적서_002, ...
TEMPLATES = [
    ("회의록", "정기 회의록 {n}호\n- 안건 1: 예산 검토\n- 안건 2: 일정 조정\n"),
    ("견적서", "견적서 {n}번\n품목: 서버 유지보수\n금액: 1,200,000원\n"),
    ("업무보고", "주간 업무 보고 {n}주차\n월: 고객 미팅\n화: 문서 작업\n"),
    ("메모", "메모 {n}: 점심 회의 12시, 회의실 B\n"),
    ("프로젝트_계획", "프로젝트 계획서 {n}\n1단계: 요구사항 분석\n2단계: 설계\n"),
]

# 미끼 파일 2개: 이름순으로 맨 앞과 맨 뒤에 오게 한다 (랜섬웨어가 어느 방향으로 훑어도 일찍 걸리게).
# "!"는 모든 이름보다 앞, "힣"(한글 마지막 글자)은 한글 이름보다 뒤에 온다. ("zzz"는 한글보다 앞이라 안 됨)
# "~"로 시작하면 안 된다: 탐지 엔진이 "~"로 시작하는 파일을 워드 임시 파일로 보고 무시한다.
CANARY_NAMES = ["!000_가짜_고객명단.xlsx", "힣_가짜_급여대장.xlsx"]
CANARY_CONTENT = "이 파일은 미끼 파일입니다. 실제 고객 정보가 아닙니다.\n"

MIN_FILE_BYTES = 2048


def fill(content):
    """내용을 MIN_FILE_BYTES 이상이 될 때까지 반복한다."""
    repeat = MIN_FILE_BYTES // len(content.encode("utf-8")) + 1
    return content * repeat


def main(count=DEFAULT_COUNT):
    # 이전 실험의 흔적(.locked 파일, 랜섬노트, 남은 파일)을 모두 지우고 새로 시작한다.
    # 1000개로 만든 뒤 100개로 다시 만들 때 남는 파일이 없게 하기 위함이기도 하다.
    if TEST_DIR.exists():
        shutil.rmtree(TEST_DIR)
    TEST_DIR.mkdir()

    # 번호 자릿수를 개수에 맞춘다 (100개 → 001, 1000개 → 0001)
    # 그래야 탐색기에서 이름순으로 정렬해도 순서가 맞다.
    width = len(str(count))
    for i in range(1, count + 1):
        prefix, content = TEMPLATES[(i - 1) % len(TEMPLATES)]
        name = f"{prefix}_{i:0{width}}.txt"
        (TEST_DIR / name).write_text(fill(content.format(n=i)), encoding="utf-8")

    for name in CANARY_NAMES:
        (TEST_DIR / name).write_text(fill(CANARY_CONTENT), encoding="utf-8")

    print(f"[setup] {TEST_DIR} 에 더미 파일 {count}개 + 미끼 파일 {len(CANARY_NAMES)}개를 만들었습니다.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="테스트용 더미 파일 생성")
    parser.add_argument("--count", type=int, default=DEFAULT_COUNT,
                        help=f"만들 더미 파일 개수 (기본 {DEFAULT_COUNT})")
    args = parser.parse_args()
    main(args.count)
