"""
main.py — RansomGuard 의 유일한 실행 파일

모든 기능을 이 파일 하나로 실행한다. 뒤에 붙이는 단어(하위 명령)로 무엇을 할지 고른다.
  python main.py run          방어 시작 (백업 → 감시 → 경보 시 차단·복원·검증)
  python main.py setup        시험용 더미 파일 만들기
  python main.py attack       가짜 랜섬웨어 실행 (다른 터미널에서, 방어를 켠 뒤)
  python main.py backup       지금 상태를 수동으로 백업
  python main.py recover      백업에서 수동 복원 + 검증
  python main.py verify       피해 0 검증만
  python main.py blocklist    차단 목록 보기 / 해제
  python main.py sysmon       Sysmon 에 기록 규칙 적용 / 설치 (관리자 터미널에서)
  python main.py check        범인 찾기(Sysmon)가 동작하는지 점검 (관리자 터미널에서)
  python main.py <명령> --help   명령별 옵션 보기

왜 실행 파일을 하나로 모았나?
  예전에는 detector.py, recover.py, blocker.py ... 7개 파일을 각각 실행해야 해서
  처음 보는 사람이 무엇을 켜야 할지 알 수 없었다. 입구를 하나로 모으면
  사용자는 이 파일만 알면 되고, 부품(ransomguard/ 폴더)은 역할별로 나뉜 채 그대로 둘 수 있다.

왜 각 명령의 부품을 "그 명령을 실행할 때" 불러오나?
  예를 들어 setup 은 파일만 만들면 되는데, 맨 위에서 전부 불러오면 Sysmon 읽기용
  라이브러리(pywin32)까지 불러온다. 필요한 것만 불러오면 빠르고, 한 부품에 문제가
  있어도 상관없는 명령은 계속 쓸 수 있다.
"""

import argparse
import subprocess
import sys
from pathlib import Path


def cmd_run(args):
    from ransomguard import detector
    detector.main(args)


def cmd_setup(args):
    from ransomguard.testing import setup_test_files
    setup_test_files.main(args.count)


def cmd_attack(args):
    # 공격기는 "별도 프로세스"로 실행한다. 이 프로세스(main.py) 안에서 돌리면
    # 차단 모듈이 범인을 main.py 로 기록해, 이후 main.py 실행이 전부 막히게 된다.
    script = Path(__file__).resolve().parent / "ransomguard" / "testing" / "attack_sim.py"
    return subprocess.run([sys.executable, str(script), "--delay", str(args.delay)]).returncode


def cmd_backup(args):
    from ransomguard import backup, config as cfg
    try:
        n = backup.create_snapshot()
    except backup.SuspiciousFolderError as exc:
        print(f"[백업 거부] 보호 폴더가 이미 공격받은 흔적: {exc} → {exc.kept}")
        print("시험 중이었다면 python main.py recover 로 복원하거나 python main.py setup 으로 새로 만드세요.")
        return 1
    print(f"[백업] {cfg.WATCH_DIR} → {cfg.SNAPSHOT_DIR} ({n}개 파일)")


def cmd_recover(args):
    from ransomguard import recover
    recover.main(args.files)


def cmd_verify(args):
    from ransomguard.verify import verify
    result = verify()
    print(("[검증 통과] " if result["ok"] else "[검증 실패] ") + result["reason"])
    return 0 if result["ok"] else 1


def cmd_blocklist(args):
    from ransomguard import blocker
    blocker.manage(args.unblock)


def cmd_check(args):
    """
    범인 찾기(Sysmon)가 이 PC 에서 실제로 동작하는지 단계별로 점검한다. 아무것도 바꾸지 않는다.

    왜 필요한가?
      범인 찾기가 실패하면 차단·자동 복원이 전부 일어나지 않는데, 원인은 여러 가지다
      (권한 없음 / Sysmon 미설치 / 설정 미적용 / 기록은 있는데 해석 실패).
      시험 공격을 매번 돌려 보며 추측하는 대신, 어느 단계에서 막히는지 바로 보여 준다.
    """
    import os
    from collections import Counter
    import psutil
    from ransomguard import config as cfg
    from ransomguard.culprit import CulpritFinder
    from ransomguard.detector import is_admin

    ok = True
    admin = is_admin()
    print(f"1. 관리자 권한: {'예' if admin else '아니오 ← Sysmon 기록을 읽으려면 관리자 터미널에서 실행해야 합니다'}")
    ok &= admin

    service = None
    for name in ("Sysmon64", "Sysmon"):
        try:
            service = psutil.win_service_get(name).as_dict()
            break
        except psutil.Error:
            pass
    if service:
        print(f"2. Sysmon 서비스: {service['name']} ({service['status']})")
        ok &= service["status"] == "running"
    else:
        print("2. Sysmon 서비스: 없음 ← python main.py sysmon --exe <Sysmon64.exe 경로> 로 설치하세요")
        return 1

    finder = CulpritFinder()
    try:
        latest = finder._get_latest_record_id()
        print(f"3. Sysmon 기록 읽기: 성공 (마지막 기록 번호 {latest})")
    except Exception as exc:
        print(f"3. Sysmon 기록 읽기: 실패 ← {exc}")
        return 1

    minutes = args.minutes
    xpath = ("*[System[(EventID=11 or EventID=23 or EventID=26) and "
             f"TimeCreated[timediff(@SystemTime) <= {minutes * 60 * 1000}]]]")
    try:
        records = [r for r in finder._query_events(xpath) if finder._is_target_file(r["target"])]
    except Exception as exc:
        print(f"4. test_files 기록 해석: 실패 ← {exc}")
        return 1
    print(f"4. 최근 {minutes}분 test_files 파일 기록: {len(records)}건")
    if not records:
        print("   ← 기록이 없습니다. python main.py sysmon 으로 기록 규칙을 적용하세요")
        return 1

    # 범인 찾기와 같은 기준(서로 다른 파일 수)으로 프로세스별 순위를 보여 준다
    files = {}
    images = {}
    for r in records:
        key = (r["pid"], r["process_guid"])
        files.setdefault(key, set()).add(os.path.normcase(r["target"]))
        images[key] = r["image"]
    print("5. 파일을 가장 많이 건드린 프로세스 (범인 후보 순위):")
    for (pid, guid), names in sorted(files.items(), key=lambda kv: -len(kv[1]))[:5]:
        alive = "실행 중" if psutil.pid_exists(pid) else "종료됨"
        print(f"   PID {pid:<6} 파일 {len(names):>3}개  {alive}  {images[(pid, guid)]}")
    me = os.getpid()
    print(f"   (참고: 지금 이 점검 프로그램의 PID 는 {me})")
    print("→ 여기까지 나오면 범인 찾기에 필요한 기록은 정상입니다." if ok else
          "→ 위에서 ← 표시된 문제를 먼저 해결하세요.")
    return 0 if ok else 1


def cmd_sysmon(args):
    """범인 찾기에 필요한 기록 규칙을 Sysmon 에 적용한다 (관리자 터미널에서)."""
    from ransomguard import sysmon_setup
    from ransomguard.detector import is_admin
    if args.show:
        print(sysmon_setup.build_rules())   # 적용하지 않고 규칙만 보여 준다
        return 0
    if not is_admin():
        print("관리자 권한이 필요합니다. 관리자 터미널에서 다시 실행하세요.")
        return 1
    try:
        code = sysmon_setup.apply(args.exe)
    except FileNotFoundError as exc:
        print(exc)
        return 1
    print("[Sysmon] 완료 — python main.py check 로 확인하세요." if code == 0 else
          f"[Sysmon] 실패 (종료 코드 {code}) — 위 Sysmon 메시지를 확인하세요.")
    return code


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python main.py",
        description="RansomGuard — 랜섬웨어 행위 기반 탐지·차단·복구 시스템")
    sub = parser.add_subparsers(dest="command", metavar="<명령>", required=True)

    p = sub.add_parser("run", help="방어 시작 (백업 → 감시 → 경보 시 차단·복원·검증)")
    p.add_argument("--config", type=Path, default=None,
                   help="설정 파일 경로 (기본: config.json, 없으면 코드 기본값 사용)")
    p.add_argument("--threshold", type=int, default=None, help="경보 임계값 (기본 80)")
    p.add_argument("--window", type=int, default=None, help="최근 몇 초를 볼지 (기본 10)")
    p.add_argument("--quiet", action="store_true",
                   help="파일 이벤트 하나하나(monitor)를 화면·로그에 남기지 않음")
    p.add_argument("--dry-run", action="store_true",
                   help="연습 모드: 공격 프로세스를 죽이지 않고 '죽였을 대상'만 기록")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("setup", help="시험용 더미 파일 만들기 (test_files/ 를 새로 만듦)")
    p.add_argument("--count", type=int, default=100, help="더미 파일 개수 (기본 100)")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("attack", help="가짜 랜섬웨어 실행 (test_files/ 만 망가뜨림)")
    p.add_argument("--delay", type=float, default=0.15,
                   help="파일 하나를 망가뜨린 뒤 쉬는 시간(초), 기본 0.15 / 0 이면 최대 속도")
    p.set_defaults(func=cmd_attack)

    p = sub.add_parser("backup", help="지금 test_files/ 를 수동으로 백업")
    p.set_defaults(func=cmd_backup)

    p = sub.add_parser("recover", help="백업에서 복원 + 피해 0 검증")
    p.add_argument("--files", nargs="+", metavar="이름",
                   help="이 파일들만 복원 (생략하면 전체 복원)")
    p.set_defaults(func=cmd_recover)

    p = sub.add_parser("verify", help="피해 0 검증만 (아무것도 바꾸지 않음)")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("sysmon", help="Sysmon 에 기록 규칙 적용 / 설치 (관리자 터미널에서)")
    p.add_argument("--exe", type=Path, default=None,
                   help="Sysmon 이 아직 없을 때: 내려받은 Sysmon64.exe 경로")
    p.add_argument("--show", action="store_true", help="적용하지 않고 규칙만 보여 주기")
    p.set_defaults(func=cmd_sysmon)

    p = sub.add_parser("check", help="범인 찾기(Sysmon)가 동작하는지 점검 (관리자 터미널에서)")
    p.add_argument("--minutes", type=int, default=30, help="최근 몇 분의 기록을 볼지 (기본 30)")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("blocklist", help="차단 목록 보기 / 오탐 해제")
    p.add_argument("--unblock", type=int, metavar="번호", help="이 번호의 차단 해제")
    p.set_defaults(func=cmd_blocklist)
    return parser


def main():
    args = build_parser().parse_args()
    sys.exit(args.func(args) or 0)


if __name__ == "__main__":
    main()
