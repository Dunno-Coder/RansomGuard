"""
main.py — RansomGuard 의 유일한 실행 파일

모든 기능을 이 파일 하나로 실행한다. 뒤에 붙이는 단어(하위 명령)로 무엇을 할지 고른다.
  python main.py run          방어 시작 (백업 → 감시 → 경보 시 차단·복원·검증)
  python main.py setup        시험용 더미 파일 만들기
  python main.py attack       가짜 랜섬웨어 실행 (다른 터미널에서, 방어를 켠 뒤)
  python main.py backup       지금 상태를 수동으로 백업
  python main.py vault-unlock 백업 보관소(backup_vault/) ACL 잠금 해제 (수동 정리용)
  python main.py test-vault-acl 백업 보관소 ACL 자가 레드티밍 테스트 (T1490 차단 검증)
  python main.py recover      백업에서 수동 복원 + 검증
  python main.py verify       피해 0 검증만
  python main.py verify-log   log.jsonl 감사 로그 무결성 검증
  python main.py benchmark    임계값 민감도·오탐률·피해 반경 자동 벤치마크
  python main.py ablation     피처별 기여도 측정 Ablation Study (임계값 80 고정)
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
    cmd = [sys.executable, str(script), "--delay", str(args.delay)]
    if args.evade_canary:
        cmd.append("--evade-canary")
    if args.partial:
        cmd.append("--partial")
    return subprocess.run(cmd).returncode


def cmd_backup(args):
    from ransomguard import backup, config as cfg, ui
    try:
        n = backup.create_snapshot()
    except backup.SuspiciousFolderError as exc:
        ui.event("fail", "백업 거부", f"보호 폴더가 이미 공격받은 흔적: {exc}")
        ui.note(f"{exc.kept} — 시험 중이었다면 python main.py recover 로 복원하거나 setup 으로 새로 만드세요.")
        return 1
    ui.event("ok", "백업", f"{n}개 파일 → {cfg.SNAPSHOT_DIR.relative_to(cfg.BASE_DIR)} (ACL 잠금 적용)")


def cmd_vault_unlock(args):
    from ransomguard import backup, ui
    unlocked = backup.unlock_vault()
    if unlocked:
        ui.event("ok", "잠금 해제", f"ACL 해제 완료: {', '.join(unlocked)}")
    else:
        ui.event("info", "잠금 해제", "해제할 백업 대상이 없습니다")
    return 0


def cmd_test_vault_acl(args):
    from ransomguard import backup, ui
    result = backup.test_vault_acl()
    if result["ok"]:
        ui.event("ok", "레드티밍 통과", f"backup_vault/snapshot/{result['target']} 덮어쓰기·삭제 모두 OS ACL 로 차단됨")
        return 0
    ui.event("fail", "레드티밍 실패", f"차단 미흡 (덮어쓰기={result['overwrite_blocked']}, 삭제={result['delete_blocked']}, 읽기={result['readable']})")
    return 1


def cmd_recover(args):
    from ransomguard import recover
    recover.main(args.files)


def cmd_verify(args):
    from ransomguard import ui
    from ransomguard.verify import verify
    result = verify()
    ui.verify_result(result)
    return 0 if result["ok"] else 1


def cmd_verify_log(args):
    from ransomguard import ui
    from ransomguard.logger import verify_log_chain
    result = verify_log_chain()
    if result["ok"]:
        ui.event("ok", "VERIFIED", f"총 {result['total']}건의 감사 로그 무결성 검증 통과")
        return 0
    ui.event("fail", "TAMPERED", f"최초 변조 라인: {result['tampered_line']}번 줄 ({result['reason']})")
    return 1


def cmd_benchmark(args):
    from ransomguard.testing import benchmark
    benchmark.main(
        thresholds=args.thresholds,
        file_count=args.count,
        delay=args.delay,
        benign_count=args.benign_count,
        repeats=args.repeats,
    )


def cmd_ablation(args):
    from ransomguard.testing import benchmark
    benchmark.run_ablation(
        threshold=args.threshold,
        file_count=args.count,
        delay=args.delay,
        benign_count=args.benign_count,
        repeats=args.repeats,
    )


def cmd_blocklist(args):
    from ransomguard import blocker
    blocker.manage(args.unblock, clear=args.clear)


def cmd_check(args):
    """
    범인 찾기(Sysmon)가 이 PC 에서 실제로 동작하는지 단계별로 점검한다. 아무것도 바꾸지 않는다.

    왜 필요한가?
      범인 찾기가 실패하면 차단·자동 복원이 전부 일어나지 않는데, 원인은 여러 가지다
      (권한 없음 / Sysmon 미설치 / 설정 미적용 / 기록은 있는데 해석 실패).
      시험 공격을 매번 돌려 보며 추측하는 대신, 어느 단계에서 막히는지 바로 보여 준다.
    """
    import os
    import psutil
    from ransomguard import ui
    from ransomguard.culprit import CulpritFinder
    from ransomguard.detector import is_admin

    admin = is_admin()
    ui.step(1, admin, "관리자 권한", "예" if admin else "아니오",
            None if admin else "Sysmon 기록은 관리자만 읽을 수 있습니다. 관리자 터미널에서 다시 실행하세요.")

    service = None
    for name in ("Sysmon64", "Sysmon"):
        try:
            service = psutil.win_service_get(name).as_dict()
            break
        except psutil.Error:
            pass
    if not service:
        ui.step(2, False, "Sysmon 서비스", "없음",
                "python main.py sysmon --exe <Sysmon64.exe 경로> 로 설치하세요.")
        return 1
    running = service["status"] == "running"
    ui.step(2, running, "Sysmon 서비스", f"{service['name']} ({service['status']})")

    finder = CulpritFinder()
    try:
        latest = finder._get_latest_record_id()
    except Exception as exc:
        ui.step(3, False, "Sysmon 기록 읽기", "실패", str(exc))
        return 1
    ui.step(3, True, "Sysmon 기록 읽기", f"마지막 기록 번호 {latest}")

    minutes = args.minutes
    xpath = ("*[System[(EventID=11 or EventID=23 or EventID=26) and "
             f"TimeCreated[timediff(@SystemTime) <= {minutes * 60 * 1000}]]]")
    try:
        records = [r for r in finder._query_events(xpath) if finder._is_target_file(r["target"])]
    except Exception as exc:
        ui.step(4, False, "test_files 기록", "해석 실패", str(exc))
        return 1
    ui.step(4, bool(records), "test_files 기록", f"최근 {minutes}분 {len(records)}건")
    if not records:
        # Sysmon 규칙은 적용한 뒤에 일어난 일만 기록한다. 규칙이 정상이어도
        # 그동안 test_files 의 파일을 아무도 건드리지 않았으면 0건이 나온다.
        ui.note(f"최근 {minutes}분 동안 test_files 의 파일이 생성·삭제되지 않았으면 0건이 정상입니다.")
        ui.note("python main.py setup 으로 파일을 새로 만든 뒤 다시 check 하세요.")
        ui.note("그래도 0건이면 python main.py sysmon 으로 기록 규칙을 다시 적용하세요.")
        return 1

    # 범인 찾기와 같은 기준(서로 다른 파일 수)으로 프로세스별 순위를 보여 준다
    files, images = {}, {}
    for r in records:
        key = (r["pid"], r["process_guid"])
        files.setdefault(key, set()).add(os.path.normcase(r["target"]))
        images[key] = r["image"]
    ui.step(5, True, "범인 후보 순위", f"파일을 가장 많이 건드린 프로세스 (이 점검의 PID {os.getpid()})")
    ui.table(["PID", "파일 수", "상태", "실행 파일"],
             [[pid, len(names), "실행 중" if psutil.pid_exists(pid) else "종료됨", images[(pid, guid)]]
              for (pid, guid), names in sorted(files.items(), key=lambda kv: -len(kv[1]))[:5]])
    ok = admin and running
    if ok:
        ui.event("ok", "점검 완료", "범인 찾기에 필요한 기록이 정상입니다")
    else:
        ui.event("fail", "점검 완료", "위에서 '문제'로 표시된 단계를 먼저 해결하세요")
    return 0 if ok else 1


def cmd_sysmon(args):
    """범인 찾기에 필요한 기록 규칙을 Sysmon 에 적용한다 (관리자 터미널에서)."""
    from ransomguard import sysmon_setup, ui
    from ransomguard.detector import is_admin
    if args.show:
        print(sysmon_setup.build_rules())   # 적용하지 않고 규칙만 보여 준다 (XML 그대로)
        return 0
    if not is_admin():
        ui.error("관리자 권한이 필요합니다.", "관리자 터미널에서 다시 실행하세요.")
        return 1
    try:
        code = sysmon_setup.apply(args.exe)
    except FileNotFoundError as exc:
        ui.error(str(exc))
        return 1
    if code == 0:
        ui.event("ok", "Sysmon", "기록 규칙 적용 완료")
        ui.note("python main.py check 로 확인하세요.")
    else:
        ui.event("fail", "Sysmon", f"실패 (종료 코드 {code})")
        ui.note("위에 나온 Sysmon 메시지를 확인하세요.")
    return code


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python main.py",
        description="RansomGuard — 랜섬웨어 행위 기반 탐지·차단·복구 시스템")
    parser.add_argument("--debug", action="store_true",
                        help="오류가 나면 자세한 내역(traceback)을 그대로 보여 줌")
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
    p.add_argument("--evade-canary", action="store_true",
                   help="미끼 파일(canary)을 건드리지 않고 일반 파일만 암호화")
    p.add_argument("--partial", action="store_true",
                   help="앞 4KB 헤더만 무작위 바이트로 덮어쓰는 부분 암호화 모드")
    p.set_defaults(func=cmd_attack)

    p = sub.add_parser("backup", help="지금 test_files/ 를 수동으로 백업 (완료 후 ACL 잠금)")
    p.set_defaults(func=cmd_backup)

    p = sub.add_parser("vault-unlock", help="backup_vault/ 의 OS ACL 잠금 해제 (수동 정리용)")
    p.set_defaults(func=cmd_vault_unlock)

    p = sub.add_parser("test-vault-acl", help="잠긴 backup_vault/ 에 덮어쓰기·삭제를 시도해 T1490 ACL 차단을 검증")
    p.set_defaults(func=cmd_test_vault_acl)

    p = sub.add_parser("recover", help="백업에서 복원 + 피해 0 검증")
    p.add_argument("--files", nargs="+", metavar="이름",
                   help="이 파일들만 복원 (생략하면 전체 복원)")
    p.set_defaults(func=cmd_recover)

    p = sub.add_parser("verify", help="피해 0 검증만 (아무것도 바꾸지 않음)")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("verify-log", help="log.jsonl 감사 로그의 해시 체인 무결성 검증")
    p.set_defaults(func=cmd_verify_log)

    p = sub.add_parser("benchmark", help="임계값 민감도·오탐률·피해 반경 벤치마크 실행")
    p.add_argument("--count", type=int, default=1000,
                   help="더미 파일 개수 (기본 1000)")
    p.add_argument("--thresholds", type=int, nargs="+", default=[40, 50, 60, 70, 80, 90],
                   help="측정할 경보 임계값 목록 (기본: 40 50 60 70 80 90)")
    p.add_argument("--delay", type=float, default=0.025,
                   help="시뮬레이터 작업 간 지연 시간(초), 기본 0.025")
    p.add_argument("--benign-count", type=int, default=50,
                   help="정상 대량 작업 대상 파일 수 (기본 50)")
    p.add_argument("--repeats", type=int, default=3,
                   help="시나리오별 반복 측정 횟수 (기본 3)")
    p.set_defaults(func=cmd_benchmark)

    p = sub.add_parser("ablation", help="피처별 기여도 측정 Ablation Study (임계값 80 고정)")
    p.add_argument("--threshold", type=int, default=80,
                   help="고정 경보 임계값 (기본 80)")
    p.add_argument("--count", type=int, default=1000,
                   help="더미 파일 개수 (기본 1000)")
    p.add_argument("--delay", type=float, default=0.025,
                   help="시뮬레이터 작업 간 지연 시간(초), 기본 0.025")
    p.add_argument("--benign-count", type=int, default=50,
                   help="정상 대량 작업 대상 파일 수 (기본 50)")
    p.add_argument("--repeats", type=int, default=3,
                   help="시나리오별 반복 측정 횟수 (기본 3)")
    p.set_defaults(func=cmd_ablation)

    p = sub.add_parser("sysmon", help="Sysmon 에 기록 규칙 적용 / 설치 (관리자 터미널에서)")
    p.add_argument("--exe", type=Path, default=None,
                   help="Sysmon 이 아직 없을 때: 내려받은 Sysmon64.exe 경로")
    p.add_argument("--show", action="store_true", help="적용하지 않고 규칙만 보여 주기")
    p.set_defaults(func=cmd_sysmon)

    p = sub.add_parser("check", help="범인 찾기(Sysmon)가 동작하는지 점검 (관리자 터미널에서)")
    p.add_argument("--minutes", type=int, default=30, help="최근 몇 분의 기록을 볼지 (기본 30)")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("blocklist", help="차단 목록 보기 / 오탐 해제 / 전체 초기화")
    p.add_argument("--unblock", type=int, metavar="번호", help="이 번호의 차단 해제")
    p.add_argument("--clear", action="store_true", help="차단 목록 전체 초기화")
    p.set_defaults(func=cmd_blocklist)

    # --debug 는 명령 앞(python main.py --debug run)과 뒤(python main.py run --debug) 어디에 써도 되게 한다.
    # SUPPRESS: 명령 뒤에 안 썼을 때 앞에서 정한 값을 덮어쓰지 않게 한다.
    for p in sub.choices.values():
        p.add_argument("--debug", action="store_true", default=argparse.SUPPRESS,
                       help="오류가 나면 자세한 내역(traceback)을 그대로 보여 줌")
    return parser


def main():
    args = build_parser().parse_args()
    try:
        code = args.func(args)
    except KeyboardInterrupt:
        code = 130
    except Exception as exc:
        # 예상하지 못한 오류: 긴 오류 내역(traceback) 대신 한 줄로 보여 준다.
        # 자세한 내역이 필요하면 --debug 를 붙여 다시 실행한다.
        if args.debug:
            raise
        from ransomguard import ui
        ui.error(f"{type(exc).__name__}: {exc}", "자세한 내역: 명령 뒤에 --debug 를 붙여 다시 실행하세요.")
        code = 1
    sys.exit(code or 0)


if __name__ == "__main__":
    main()
