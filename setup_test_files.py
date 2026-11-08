"""
setup_test_files.py — 테스트용 더미 파일을 만든다.

왜 필요한가?
  부하 생성기(load_gen.py)를 돌리면 test_files/ 안의 파일이 덮어써진다.
  실험을 몇 번이고 반복하려면 "깨끗한 초기 상태"를 언제든 다시 만들 수
  있어야 한다. 이 스크립트가 그 역할을 한다.

안전 원칙:
  이 스크립트는 오직 ./test_files/ 폴더 안에만 파일을 만든다.
"""

from pathlib import Path

# 이 스크립트가 있는 폴더 기준으로 test_files 경로를 잡는다.
# (어느 위치에서 실행하든 항상 같은 폴더를 가리키게 하기 위함)
BASE_DIR = Path(__file__).resolve().parent
TEST_DIR = BASE_DIR / "test_files"

# 평범한 업무 문서처럼 보이는 더미 파일들 (내용은 사람이 읽을 수 있는 글자)
DUMMY_FILES = {
    "회의록_2026_11.txt": "11월 정기 회의록\n- 안건 1: 예산 검토\n- 안건 2: 일정 조정\n",
    "견적서_A사.txt": "견적서\n품목: 서버 유지보수\n금액: 1,200,000원\n",
    "업무보고.txt": "주간 업무 보고\n월: 고객 미팅\n화: 문서 작업\n",
    "메모.txt": "점심 회의 12시, 회의실 B\n",
    "프로젝트_계획.txt": "프로젝트 계획서\n1단계: 요구사항 분석\n2단계: 설계\n",
}

# 미끼(canary) 파일: 사람은 평소에 절대 열거나 고치지 않는 파일.
# 이름만 그럴듯하게 붙여서 랜섬웨어가 "중요한 파일"이라고 착각하게 만든다.
# (실제 엑셀 형식이 아니라 텍스트지만, 감시 목적에는 이름만 있으면 충분하다)
CANARY_NAME = "가짜_고객명단.xlsx"
CANARY_CONTENT = "이 파일은 미끼 파일입니다. 실제 고객 정보가 아닙니다.\n"

# 파일 하나의 최소 크기. 탐지 엔진의 엔트로피 신호는 512바이트보다 작은 파일은
# 판단하지 않으므로(표본이 너무 적으면 값이 부정확함), 실제 업무 문서처럼
# 몇 KB 정도가 되도록 내용을 반복해서 채운다.
MIN_FILE_BYTES = 2048


def fill(content):
    """내용을 MIN_FILE_BYTES 이상이 될 때까지 반복한다."""
    repeat = MIN_FILE_BYTES // len(content.encode("utf-8")) + 1
    return content * repeat


def main():
    TEST_DIR.mkdir(exist_ok=True)

    for name, content in DUMMY_FILES.items():
        (TEST_DIR / name).write_text(fill(content), encoding="utf-8")

    (TEST_DIR / CANARY_NAME).write_text(fill(CANARY_CONTENT), encoding="utf-8")

    print(f"[setup] {TEST_DIR} 에 테스트 파일 {len(DUMMY_FILES) + 1}개를 만들었습니다.")


if __name__ == "__main__":
    main()
