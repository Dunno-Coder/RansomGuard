"""
test_p0_fixes.py — P0 결함 4건 수정 검증 단위 테스트

실행:
  python -m unittest ransomguard.testing.test_p0_fixes -v
"""

import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from ransomguard import config as cfg
from ransomguard import logger
from ransomguard import signals
from ransomguard.security_audit import AuditCulpritFinder
from ransomguard.detector import RansomEventHandler
from ransomguard.testing import attack_sim


class TestP0Fixes(unittest.TestCase):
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

    def test_audit_finder_queries_immediately_on_a_match(self):
        target = str(self.watch_dir / "document.txt")
        image = str(self.tmp_dir / "writer.exe")
        finder = AuditCulpritFinder()
        record = {"pid": finder.me + 1, "target": target.lower(), "image": image, "occurred": 10}
        with patch("ransomguard.security_audit.read_audit_records", return_value=[record]) as query, \
             patch("ransomguard.security_audit.psutil.Process") as process, \
             patch("ransomguard.security_audit.time.sleep") as sleep:
            process.return_value.exe.return_value = image
            process.return_value.create_time.return_value = 9
            process.return_value.cmdline.return_value = [image]
            match = finder.find([target], [target])
        self.assertEqual(match["pid"], record["pid"])
        query.assert_called_once_with(self.watch_dir, cfg.WINDOW_SECONDS)
        sleep.assert_not_called()

    def test_large_2mb_file_stride_sampling_cap_and_header_detection(self):
        """2MB(>256KB) 대용량 파일에서 256KB 스트라이드 상한으로 빠르게 header_4kb / full 을 구분한다."""
        unit = "대용량 업무 보고서 데이터 라인 - 반복 텍스트 샘플입니다.\n".encode("utf-8")
        size = 2 * 1024 * 1024  # 2MB
        p = self.watch_dir / "big_2mb.txt"
        p.write_bytes((unit * (size // len(unit) + 1))[:size])

        t0 = time.perf_counter()
        before = signals.file_entropy_profile(p)
        elapsed = time.perf_counter() - t0
        self.assertIsNotNone(before)
        self.assertLess(elapsed, 0.5)

        # 앞 4KB만 부분 암호화 -> header_4kb 로 탐지되어야 함
        attack_sim._overwrite_partial(p)
        after_partial = signals.file_entropy_profile(p)
        jump_partial = signals.detect_entropy_jump(before, after_partial)
        self.assertIsNotNone(jump_partial)
        self.assertEqual(jump_partial["mode"], signals.ENTROPY_MODE_HEADER)

        # 전체 2MB 암호화 -> full 모드로 탐지되어야 함
        p.write_bytes(os.urandom(size))
        after_full = signals.file_entropy_profile(p)
        jump_full = signals.detect_entropy_jump(before, after_full)
        self.assertIsNotNone(jump_full)
        self.assertEqual(jump_full["mode"], signals.ENTROPY_MODE_FULL)

    def test_detector_relative_path_baseline_no_subdir_collision(self):
        """하위 폴더에 같은 이름의 파일이 있어도 상대 경로 기준선이 서로 충돌하지 않는다."""
        dir_a = self.watch_dir / "team_a"
        dir_b = self.watch_dir / "team_b"
        dir_a.mkdir()
        dir_b.mkdir()

        file_a = dir_a / "report.txt"
        file_b = dir_b / "report.txt"
        file_a.write_text("팀A 평문 보고서 내용입니다.\n" * 200, encoding="utf-8")
        file_b.write_bytes(os.urandom(8192))  # 팀B는 원래 고엔트로피 파일

        handler = RansomEventHandler()
        self.assertIn("team_a/report.txt", handler.baseline)
        self.assertIn("team_b/report.txt", handler.baseline)
        self.assertLess(handler.baseline["team_a/report.txt"]["full"], 5.0)
        self.assertGreater(handler.baseline["team_b/report.txt"]["full"], 7.5)

    def test_detector_alert_runs_off_watchdog_thread(self):
        """경보 시 culprit.find() 와 on_alert 가 별도 백그라운드 Responder 스레드에서 실행된다."""
        main_tid = threading.get_ident()
        seen_tids = {}
        done_ev = threading.Event()

        class SlowCulprit:
            last_error = None

            def find(self, related_paths, trigger_paths):
                seen_tids["find"] = threading.get_ident()
                time.sleep(0.15)
                return None

        def on_alert(_culprit, _score):
            seen_tids["on_alert"] = threading.get_ident()
            done_ev.set()

        handler = RansomEventHandler(on_alert=on_alert)
        handler.culprit = SlowCulprit()

        # 임계값을 60으로 낮춰 미끼 1건으로 즉시 경보 유발
        orig_th = cfg.ALERT_THRESHOLD
        try:
            cfg.ALERT_THRESHOLD = 60
            canary = self.watch_dir / cfg.CANARY_NAMES[0]
            canary.write_text("tampered", encoding="utf-8")

            t0 = time.perf_counter()
            handler._report("수정", str(canary), False)
            analyze_elapsed = time.perf_counter() - t0

            # watchdog 스레드는 SlowCulprit(0.15s)을 기다리지 않고 즉시 리턴해야 함
            self.assertLess(analyze_elapsed, 0.1)
            self.assertTrue(done_ev.wait(timeout=2.0))
            self.assertNotEqual(seen_tids["find"], main_tid)
            self.assertNotEqual(seen_tids["on_alert"], main_tid)
        finally:
            cfg.ALERT_THRESHOLD = orig_th


if __name__ == "__main__":
    unittest.main()
