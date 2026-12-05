"""
test_p1_fixes.py — P1 보강 항목 검증 단위 테스트 (OOXML 미끼, alert 쿨다운 해제, psutil I/O 폴백)

실행:
  python -m unittest ransomguard.testing.test_p1_fixes -v
"""

import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from ransomguard import backup
from ransomguard import config as cfg
from ransomguard.culprit import CulpritFinder
from ransomguard.detector import make_responder
from ransomguard.testing import setup_test_files


class _DummyHandler:
    def __init__(self):
        self.alerted = True
        self.paused = False

    def reset(self):
        self.alerted = False


class _FailingBlocker:
    dry_run = False
    last_reason = "차단 실패: 테스트 실패 시뮬레이션"

    def block(self, culprit, score):
        return False


class TestP1Fixes(unittest.TestCase):
    def test_ooxml_canary_magic_bytes_and_validation(self):
        """미끼 .xlsx 파일이 PK\\x03\\x04 매직 바이트의 유효한 OOXML ZIP 이며 변조 시 감지된다."""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "!000_가짜_고객명단.xlsx"
            setup_test_files.write_canary_xlsx(p, min_bytes=2048)

            raw = p.read_bytes()
            self.assertEqual(raw[:4], b"PK\x03\x04")
            self.assertTrue(zipfile.is_zipfile(p))
            self.assertTrue(backup._is_valid_canary(p))

            # 앞 4바이트 변조 시 즉시 미끼 변조로 판정되어야 함
            p.write_bytes(b"XXXX" + raw[4:])
            self.assertFalse(backup._is_valid_canary(p))

    def test_alert_cooldown_releases_after_block_failure(self):
        """차단 실패 시 retry_cooldown 경과 후 handler.alerted 가 False 로 해제된다."""
        handler = _DummyHandler()
        blocker = _FailingBlocker()
        on_alert = make_responder(blocker, lambda: handler, retry_cooldown=0.2)

        self.assertTrue(handler.alerted)
        on_alert(None, 90)
        # 쿨다운 전에는 아직 True
        self.assertTrue(handler.alerted)
        # 쿨다운 경과 후에는 False 로 풀려 재시도 가능
        time.sleep(0.35)
        self.assertFalse(handler.alerted)

    def test_culprit_protected_check_excludes_self_and_system(self):
        """psutil 폴백의 보호 대상 필터가 자신·부모·Windows 핵심 프로세스를 제외한다."""
        finder = CulpritFinder()
        self.assertTrue(finder._is_protected(finder.me, "python.exe"))
        self.assertTrue(finder._is_protected(4, "System"))
        self.assertTrue(finder._is_protected(99999, "explorer.exe"))
        self.assertTrue(finder._is_protected(99999, "svchost.exe"))
        self.assertFalse(finder._is_protected(99999, "evil_ransom.exe"))


if __name__ == "__main__":
    unittest.main()
