"""RansomGuard 명령줄 진입점 (python main.py --help)."""

import argparse
import subprocess
import sys
from pathlib import Path


def cmd_run(args):
    from ransomguard import detector

    return detector.main(args)


def cmd_file_audit(args):
    from ransomguard import config as cfg, ui
    from ransomguard.audit_setup import configure_file_audit, probe_file_audit
    from ransomguard.detector import is_admin
    from ransomguard.security_audit import EVENT_ID

    if not is_admin():
        ui.error("Windows 파일 감사를 설정하거나 점검하려면 관리자 터미널이 필요합니다.")
        return 1
    if not cfg.WATCH_DIR.is_dir():
        ui.error(f"보호 폴더가 없습니다: {cfg.WATCH_DIR}", "시험 파일을 준비하려면 python main.py setup 을 실행하세요.")
        return 1

    if args.configure_audit:
        configure_file_audit(cfg.WATCH_DIR)
    if not probe_file_audit(cfg.WATCH_DIR):
        ui.error(f"보호 폴더의 임시 파일에 대한 보안 이벤트 {EVENT_ID}을 확인하지 못했습니다.",
                 "python main.py audit-setup 을 실행하고 Windows 파일 시스템 감사 정책을 확인하세요.")
        return 1
    title = "파일 감사 설정 완료" if args.configure_audit else "파일 감사 점검 완료"
    ui.event("ok", title, f"보호 폴더 임시 파일의 Windows 보안 이벤트 {EVENT_ID} 확인")
    return 0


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


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python main.py",
        description="RansomGuard — 랜섬웨어 행위 기반 탐지·차단·복구 시스템")
    parser.add_argument("--debug", action="store_true",
                        help="오류가 나면 자세한 내역(traceback)을 그대로 보여 줌")
    sub = parser.add_subparsers(dest="command", metavar="<명령>", required=True)

    p = sub.add_parser("run", help="Windows 파일 감사 기반 방어 시작")
    p.add_argument("--config", type=Path, default=None,
                   help="설정 파일 경로 (기본: config.json, 없으면 코드 기본값 사용)")
    p.add_argument("--window", type=int, default=None, help="최근 몇 초를 볼지 (기본 10)")
    p.add_argument("--host-logs", type=Path, help="호스트로 로그를 전송할 공유폴더 경로")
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

    p = sub.add_parser("ablation", help="피처별 기여도 측정 Ablation Study")
    p.add_argument("--threshold", type=int, default=60,
                   help="시험용 경보 임계값 (기본 60)")
    p.add_argument("--count", type=int, default=1000,
                   help="더미 파일 개수 (기본 1000)")
    p.add_argument("--delay", type=float, default=0.025,
                   help="시뮬레이터 작업 간 지연 시간(초), 기본 0.025")
    p.add_argument("--benign-count", type=int, default=50,
                   help="정상 대량 작업 대상 파일 수 (기본 50)")
    p.add_argument("--repeats", type=int, default=3,
                   help="시나리오별 반복 측정 횟수 (기본 3)")
    p.set_defaults(func=cmd_ablation)

    p = sub.add_parser("audit-setup", help="Windows 파일 감사 설정 및 점검 (관리자 터미널)")
    p.set_defaults(func=cmd_file_audit, configure_audit=True)

    p = sub.add_parser("check", help="임시 파일로 Windows 보안 이벤트 4663 확인 (관리자 터미널)")
    p.set_defaults(func=cmd_file_audit, configure_audit=False)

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
