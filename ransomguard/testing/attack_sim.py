"""
attack_sim.py — 방어 시스템 시험용 "가짜 랜섬웨어" (실제 암호화 없음)

왜 필요한가?
  탐지 → 차단 → 복원 → 검증이 실제로 이어지는지 보려면, 랜섬웨어처럼 "행동"하는
  무언가가 있어야 한다. 진짜 랜섬웨어를 쓸 수는 없으므로, 겉으로 보이는 행동만 흉내 낸다.

흉내 내는 행동 (탐지 엔진의 신호 4가지가 모두 걸리도록):
  - 랜섬노트(README_랜섬노트.txt)를 하나 남긴다         → 랜섬노트 감지 (증거 기록)
  - 파일을 이름순으로 하나씩 무작위 데이터로 덮어쓴다     → 엔트로피 급증
    (이름순이므로 맨 앞의 미끼 파일 "!000_..."이 가장 먼저 걸린다 → 미끼 파일)
  - 덮어쓴 파일 이름 뒤에 .locked 를 붙인다              → 확장자 일괄 변경
  - 짧은 간격으로 계속 반복한다                           → 변경 급증

실제 랜섬웨어와 다른 점:
  - 암호화가 아니라 무작위 데이터로 덮어쓴다. 되돌릴 "열쇠"가 없으므로
    복구는 오직 백업(backup_vault/)으로만 가능하다 — 그게 이 시험의 핵심이다.
  - 일부러 천천히(기본 0.15초에 1개) 움직여, 공격 "도중에" 막히는지 볼 수 있게 했다.

사용법 (탐지 엔진을 먼저 켠 뒤, 다른 터미널에서):
  python main.py attack               → 기본 속도(파일당 0.15초)
  python main.py attack --delay 0     → 최대 속도 (빠른 랜섬웨어 흉내)

안전 원칙:
  - 오직 이 프로젝트의 ./test_files/ 안에서만 동작한다. 다른 경로는 받지도 않는다.
  - 망가진 test_files 는 recover.py 로 복원하거나 setup_test_files.py 로 새로 만들면 된다.
"""

import argparse
import os
import time
from pathlib import Path

# 일부러 방어 시스템 코드(ransomguard 패키지)를 하나도 가져오지 않는다.
# 공격기는 방어 시스템과 무관한 "바깥 프로그램"이어야 시험이 의미가 있고,
# main.py attack 은 이 파일을 별도 프로세스로 실행한다. 그래야 차단 모듈이 범인을
# "attack_sim.py" 로 기록한다. (main.py 로 기록되면 이후 main.py 실행이 전부 막힌다)
BASE_DIR = Path(__file__).resolve().parents[2]       # ransomguard/testing/ → 프로젝트 폴더
TARGET = BASE_DIR / "test_files"   # 대상 폴더는 고정. 설정·명령줄로 바꿀 수 없다.
NOTE_NAME = "README_랜섬노트.txt"
NOTE_TEXT = ("your files are encrypted. pay bitcoin to decrypt.\n"
             "(시험용 가짜 랜섬노트입니다. 실제로 암호화되지 않았습니다.)\n")


DEFAULT_DELAY = 0.15


def main(delay=DEFAULT_DELAY):
    """delay: 파일 하나를 망가뜨린 뒤 쉬는 시간(초)"""
    if not TARGET.is_dir():
        print(f"대상 폴더가 없습니다: {TARGET} (먼저 python main.py setup)")
        return

    print(f"[가짜 공격] PID {os.getpid()} — {TARGET} 공격 시작")
    (TARGET / NOTE_NAME).write_text(NOTE_TEXT, encoding="utf-8")

    count = 0
    for p in sorted(TARGET.iterdir()):
        if not p.is_file() or p.name == NOTE_NAME or p.suffix == ".locked":
            continue
        p.write_bytes(os.urandom(max(p.stat().st_size, 1)))   # 내용을 무작위 데이터로
        p.rename(p.with_name(p.name + ".locked"))              # 확장자 바꾸기
        count += 1
        time.sleep(delay)

    # 여기까지 왔다면 방어 시스템이 막지 못한 것이다 (차단되면 위에서 강제 종료된다)
    print(f"[가짜 공격] 끝까지 실행됨: {count}개 파일 망가뜨림 — 차단되지 않았습니다")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="시험용 가짜 랜섬웨어 (test_files 전용)")
    parser.add_argument("--delay", type=float, default=DEFAULT_DELAY,
                        help=f"파일 하나를 망가뜨린 뒤 쉬는 시간(초), 기본 {DEFAULT_DELAY}")
    main(parser.parse_args().delay)
