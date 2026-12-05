"""
test_header_entropy.py — 앞 4KB 헤더 부분 암호화 탐지 및 --partial 모드 단위 테스트

실행:
  python -m unittest ransomguard.testing.test_header_entropy -v
"""

import json
import os
import tempfile
import unittest
from pathlib import Path

import main as cli_main
from ransomguard import config as cfg
from ransomguard import logger
from ransomguard import signals
from ransomguard.detector import RansomEventHandler
from ransomguard.testing import attack_sim


class _NoopCulprit:
    last_error = None

    def start_watch(self):
        pass

    def find(self):
        return None


class TestHeaderOnlyEncryptionDetection(unittest.TestCase):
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

    def _make_large_dummy(self, name, target_bytes=128 * 1024):
        unit = "정기 회의록 보고서 - 예산 검토 및 프로젝트 일정 조정 안내 문서입니다.\n".encode("utf-8")
        data = (unit * (target_bytes // len(unit) + 1))[:target_bytes]
        p = self.watch_dir / name
        p.write_bytes(data)
        return p, data

    def test_large_file_partial_4kb_detected_as_header_mode(self):
        """128KB 파일의 앞 4KB만 덮어썼을 때 전체 엔트로피 변화는 작지만 header_4kb 로 탐지된다."""
        path, original_bytes = self._make_large_dummy("report_128kb.txt")
        before = signals.file_entropy_profile(path)
        self.assertIsNotNone(before)

        # 앞 4KB만 무작위 바이트로 덮어쓰고 뒷부분은 원본 그대로 유지
        attack_sim._overwrite_partial(path)
        after_bytes = path.read_bytes()
        self.assertEqual(len(after_bytes), len(original_bytes))
        self.assertEqual(after_bytes[4096:], original_bytes[4096:])
        self.assertNotEqual(after_bytes[:4096], original_bytes[:4096])

        after = signals.file_entropy_profile(path)
        self.assertIsNotNone(after)

        delta_full = after["full"] - before["full"]
        delta_head = after["head"] - before["head"]

        # 전체 엔트로피 변화량은 임계치(1.2) 미만으로 작지만, 헤더 엔트로피는 크게 급증
        self.assertLess(delta_full, cfg.ENTROPY_DELTA)
        self.assertGreaterEqual(delta_head, cfg.ENTROPY_DELTA)
        self.assertGreaterEqual(after["head"], cfg.ENTROPY_FLOOR)

        jump = signals.detect_entropy_jump(before, after)
        self.assertIsNotNone(jump)
        self.assertEqual(jump["mode"], signals.ENTROPY_MODE_HEADER)
        self.assertAlmostEqual(jump["delta"], delta_head, places=6)

    def test_large_file_full_encryption_detected_as_full_mode(self):
        """128KB 파일 전체를 암호화했을 때는 full 모드로 탐지된다."""
        path, original_bytes = self._make_large_dummy("full_128kb.txt")
        before = signals.file_entropy_profile(path)

        path.write_bytes(os.urandom(len(original_bytes)))
        after = signals.file_entropy_profile(path)

        jump = signals.detect_entropy_jump(before, after)
        self.assertIsNotNone(jump)
        self.assertEqual(jump["mode"], signals.ENTROPY_MODE_FULL)

    def test_detector_logs_entropy_mode_header_4kb_and_keeps_hash_chain(self):
        """RansomEventHandler 가 128KB 부분 암호화를 header_4kb 로 기록하고 해시 체인도 유지한다."""
        files = [self._make_large_dummy(f"doc_{i}.txt")[0] for i in range(4)]

        handler = RansomEventHandler()
        handler.culprit = _NoopCulprit()

        # 기준선에 full/head 모두 저장되었는지 확인
        self.assertIn("doc_0.txt", handler.baseline)
        self.assertIsInstance(handler.baseline["doc_0.txt"], dict)
        self.assertIn("full", handler.baseline["doc_0.txt"])
        self.assertIn("head", handler.baseline["doc_0.txt"])

        # 2개 이상 파일의 앞 4KB만 부분 암호화 -> ENT_MIN_FILES(1) 초과로 엔트로피 점수 발생
        for p in files[:3]:
            attack_sim._overwrite_partial(p)
            handler._report("수정", str(p), False)

        records = [json.loads(line) for line in cfg.LOG_FILE.read_text(encoding="utf-8").splitlines() if line.strip()]
        detect_records = [r for r in records if r["event"] == "detect"]
        self.assertTrue(detect_records, "detect 로그가 기록되지 않았습니다")
        self.assertTrue(
            any(r.get("entropy_mode") == "header_4kb" for r in detect_records),
            f"entropy_mode='header_4kb' 가 로그에 없습니다: {detect_records}",
        )

        # 해시 체인 무결성도 그대로 통과해야 함
        chain = logger.verify_log_chain()
        self.assertTrue(chain["ok"])

    def test_attack_cli_partial_option_and_cp949_safety(self):
        """main.py attack --partial 파싱 및 attack_sim.py cp949 안전성을 확인한다."""
        args = cli_main.build_parser().parse_args(["attack", "--partial"])
        self.assertTrue(args.partial)
        self.assertFalse(args.evade_canary)

        attack_path = Path(attack_sim.__file__)
        attack_path.read_text(encoding="utf-8").encode("cp949")


if __name__ == "__main__":
    unittest.main()
