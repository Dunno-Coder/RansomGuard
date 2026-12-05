"""
test_final_polish.py — 2차 리뷰 최종 마감 수정 검증 단위 테스트
  1) alert_seq 세대 카운터 락 경합 방지 (이전 실패 쿨다운이 새 경보를 덮어쓰지 않음)
  2) _is_valid_canary() 의 끝단 append 변조 및 추가 ZIP 엔트리 차단
  3) bulk_zip 의 기존 .zip 수정·갱신 시 고엔트로피(H>=5.5)에서도 ΔH≈0 으로 오탐 0 확인
  4) _find_via_psutil() 이 워크스페이스 무관 프로세스(False Kill)를 지목하지 않음 확인

실행:
  python -m unittest ransomguard.testing.test_final_polish -v
"""

import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ransomguard import backup
from ransomguard import config as cfg
from ransomguard import logger
from ransomguard import signals
from ransomguard.culprit import CulpritFinder
from ransomguard.detector import RansomEventHandler, make_responder
from ransomguard.testing import benign_sim, setup_test_files


class _FailingBlocker:
    dry_run = False
    last_reason = "차단 실패: 시뮬레이션"

    def block(self, culprit, score):
        return False


class TestFinalPolish(unittest.TestCase):
    def setUp(self):
        self._orig_watch = cfg.WATCH_DIR
        self._orig_log = cfg.LOG_FILE
        self._orig_log_monitor = cfg.LOG_MONITOR
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.watch_dir = self.tmp_dir / "watch"
        self.watch_dir.mkdir()
        cfg.WATCH_DIR = self.watch_dir
        cfg.LOG_FILE = self.tmp_dir / "log.jsonl"
        cfg.LOG_MONITOR = False
        logger._cache_file = None
        logger._cache_size = -1
        logger._cache_hash = logger.GENESIS_HASH

    def tearDown(self):
        cfg.WATCH_DIR = self._orig_watch
        cfg.LOG_FILE = self._orig_log
        cfg.LOG_MONITOR = self._orig_log_monitor
        self._tmp.cleanup()

    def test_alert_seq_prevents_stale_cooldown_from_clearing_new_alert(self):
        """이전 실패 경보(seq=1)의 쿨다운 타이머가 새 경보(seq=2)의 alerted 를 False 로 덮어쓰지 않는다."""
        handler = RansomEventHandler()
        blocker = _FailingBlocker()
        on_alert = make_responder(blocker, lambda: handler, retry_cooldown=0.25)

        # 1차 경보(seq=1) 실패 → 0.25초 뒤 seq=1 해제 예약
        with handler._state_lock:
            handler.alerted = True
            handler.alert_seq = 1
        on_alert(None, 90, alert_seq=1)

        # 0.05초 뒤 2차 경보(seq=2) 진입 시뮬레이션
        time.sleep(0.05)
        with handler._state_lock:
            handler.alerted = True
            handler.alert_seq = 2

        # 1차 쿨다운(0.25초) 만료 이후에도 seq=2 경보의 alerted 는 True 로 유지되어야 함
        time.sleep(0.3)
        self.assertTrue(handler.alerted, "이전 세대 쿨다운 타이머가 새 경보의 alerted 를 해제했습니다")
        self.assertEqual(handler.alert_seq, 2)

        # 현재 세대(seq=2)로 명시적 해제 호출 시에는 정상 해제
        self.assertTrue(handler.release_alert_if_seq(2))
        self.assertFalse(handler.alerted)

    def test_canary_validation_blocks_append_and_extra_zip_entry(self):
        """미끼 .xlsx 끝에 쓰레기 바이트를 append 하거나 ZIP 엔트리를 추가하면 변조로 차단된다."""
        p = self.watch_dir / "!000_가짜_고객명단.xlsx"
        setup_test_files.write_canary_xlsx(p, min_bytes=2048)
        self.assertTrue(backup._is_valid_canary(p))

        # 1) 끝단 append 변조 차단 확인
        orig_bytes = p.read_bytes()
        p.write_bytes(orig_bytes + b"APPENDED_GARBAGE_BYTES")
        self.assertFalse(backup._is_valid_canary(p))

        # 2) 원본 복구 후 추가 ZIP 엔트리 삽입 변조 차단 확인
        p.write_bytes(orig_bytes)
        self.assertTrue(backup._is_valid_canary(p))
        with zipfile.ZipFile(p, "a", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("evil.txt", "injected")
        self.assertFalse(backup._is_valid_canary(p))

        # 3) 미사용 죽은 상수 제거 확인
        for dead_name in ("_TMP_DIR", "_OLD_DIR", "_MANIFEST_TMP"):
            self.assertFalse(hasattr(backup, dead_name))

    def test_bulk_zip_updates_high_entropy_archives_with_zero_false_positive(self):
        """bulk_zip 이 고엔트로피 .zip 을 갱신해 _check_entropy 를 실제 통과시키면서 오탐 0 을 유지한다."""
        for i in range(1, 16):
            (self.watch_dir / f"doc_{i:02d}.txt").write_text(
                f"정상 업무 문서 {i}번 - 프로젝트 검토 내용입니다.\n" * 60,
                encoding="utf-8",
            )

        handler = RansomEventHandler()
        orig_target = benign_sim.TARGET
        try:
            benign_sim.TARGET = self.watch_dir

            # 1단계: 새 .zip 생성 후 handler 에 생성 이벤트 전달(기준선 등록)
            benign_sim.bulk_zip(count=15, delay=0)
            zips = sorted(self.watch_dir.glob("archive_batch_*.zip"))
            self.assertGreaterEqual(len(zips), 3)

            for z in zips:
                handler._report("생성", str(z), False)
                rel = z.relative_to(self.watch_dir).as_posix()
                self.assertIn(rel, handler.baseline)
                # 생성된 .zip 이 실제 고엔트로피(>= 5.5)인지 확인
                self.assertGreaterEqual(handler.baseline[rel]["full"], cfg.ENTROPY_FLOOR)

            # 2단계: 기존 .zip 을 수정·갱신하고 수정 이벤트 전달 → ΔH≈0 이므로 엔트로피 급증 0건
            for idx, z in enumerate(zips):
                with zipfile.ZipFile(z, "a", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
                    zf.writestr(f"extra_update_{idx}.txt", f"Additional normal content {idx}\n" * 60)
                jump = handler._check_entropy(str(z))
                self.assertIsNone(jump, f"정상 .zip 갱신이 엔트로피 급증으로 오탐되었습니다: {jump}")

            self.assertEqual(len(handler.entropy_jumps), 0)
            self.assertFalse(handler.alerted)
        finally:
            benign_sim.TARGET = orig_target

    def test_psutil_fallback_never_false_kills_unrelated_high_io_process(self):
        """워크스페이스·WATCH_DIR 과 무관한 고I/O 프로세스(예: chrome.exe)는 절대 범인으로 지목하지 않는다."""
        finder = CulpritFinder()
        now = time.time()
        finder._io_snapshots.append((now - 1.0, {(55555, now - 100.0): 0}))

        class _FakeChrome:
            info = {
                "pid": 55555,
                "name": "chrome.exe",
                "exe": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "cmdline": [r"C:\Program Files\Google\Chrome\Application\chrome.exe"],
                "create_time": now - 100.0,
            }

            def io_counters(self):
                return SimpleNamespace(write_bytes=50 * 1024 * 1024)  # 50MB 쓰기

            def cwd(self):
                return r"C:\Users\mhyun\AppData\Local\Google\Chrome"

            def open_files(self):
                return [SimpleNamespace(path=r"C:\Users\mhyun\AppData\Local\Google\Chrome\Cache\data_0")]

        with patch("ransomguard.culprit.psutil.process_iter", return_value=[_FakeChrome()]):
            result = finder._find_via_psutil()
        self.assertIsNone(result, "무관한 정상 프로세스(chrome.exe)가 범인으로 오탐되었습니다")


if __name__ == "__main__":
    unittest.main()
