"""
test_logger.py — 감사 로그 해시 체인·MITRE ATT&CK 태깅·verify-log CLI 단위 테스트

실행:
  python -m unittest ransomguard.testing.test_logger -v
"""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

import main as cli_main
from ransomguard import config as cfg
from ransomguard import logger


class TestLoggerHashChainAndMitre(unittest.TestCase):
    def setUp(self):
        self._orig_log_file = cfg.LOG_FILE
        self._tmp = tempfile.TemporaryDirectory()
        cfg.LOG_FILE = Path(self._tmp.name) / "log.jsonl"
        # 캐시 초기화 (새 실행 환경과 동일하게)
        logger._cache_file = None
        logger._cache_size = -1
        logger._cache_hash = logger.GENESIS_HASH

    def tearDown(self):
        cfg.LOG_FILE = self._orig_log_file
        self._tmp.cleanup()

    def _read_records(self):
        lines = cfg.LOG_FILE.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    def test_valid_hash_chain_and_restart_continuity(self):
        """정상 체인 생성, 재시작 후 체인 이어쓰기, 무결성 검증 통과를 확인한다."""
        logger.log_event("monitor", file="doc1.txt", reason="파일 생성")
        logger.log_event("canary", file="!000_가짜_고객명단.xlsx", risk_score=60, reason="미끼 파일 수정")
        logger.log_event("alert", file="doc1.txt.locked", risk_score=95, reason="위험 점수 95 ≥ 임계값 80",
                         process="attack_sim.py", pid=1234)

        # 프로그램 재시작 시뮬레이션: 메모리 캐시를 비우고 이어서 기록
        logger._cache_file = None
        logger._cache_size = -1
        logger._cache_hash = logger.GENESIS_HASH

        logger.log_event("block", process="python.exe", pid=1234, risk_score=95,
                         reason="공격 프로세스 종료 완료 (자식 0개 포함), 재실행 감시 등록")
        logger.log_event("verify", risk_score=0, reason="피해 0 검증 통과: 10개 파일 SHA-256 전부 일치",
                         total=10, matched=10)

        records = self._read_records()
        self.assertEqual(len(records), 5)

        # 첫 레코드 prev_hash 는 0*64, 이후 레코드는 직전 record_hash 와 일치해야 함
        self.assertEqual(records[0]["prev_hash"], "0" * 64)
        for idx in range(1, len(records)):
            self.assertEqual(records[idx]["prev_hash"], records[idx - 1]["record_hash"])

        # 기존 필드 보존 확인 (대시보드 호환성)
        for required_key in ("time", "event", "file", "risk_score", "reason"):
            self.assertIn(required_key, records[2])
        self.assertEqual(records[2]["process"], "attack_sim.py")
        self.assertEqual(records[2]["pid"], 1234)

        # 전체 체인 검증 통과
        result = logger.verify_log_chain()
        self.assertTrue(result["ok"])
        self.assertEqual(result["total"], 5)
        self.assertIsNone(result["tampered_line"])

    def test_mitre_auto_tagging(self):
        """이벤트 유형별 MITRE ATT&CK 매핑과 일반 로그 null 처리를 확인한다."""
        logger.log_event("alert", file="a.locked", risk_score=90, reason="위험 점수 90 ≥ 임계값 80")
        logger.log_event("canary", file="!000_가짜_고객명단.xlsx", risk_score=60, reason="미끼 파일 수정")
        logger.log_event("block", process="python.exe", pid=100, risk_score=90, reason="공격 프로세스 종료 완료")
        logger.log_event("block", process="python.exe", pid=101, reason="재실행 차단: 이전에 차단한 프로그램")
        logger.log_event("backup", reason="백업 거부: 보호 폴더가 이미 공격받은 흔적", backed_up=0)
        logger.log_event("verify", risk_score=20, reason="피해 0 검증 실패: 10개 중 8개 일치", total=10, matched=8)
        logger.log_event("monitor", file="a.txt", reason="파일 수정")
        logger.log_event("backup", reason="초기 백업 완료", backed_up=10)
        logger.log_event("block", process="python.exe", reason="차단 해제 (사람이 직접): attack.py")

        records = self._read_records()
        expected = [
            ("T1486", "Data Encrypted for Impact"),
            ("T1486", "Data Encrypted for Impact"),
            ("T1059", "Command and Scripting Interpreter"),
            ("T1059", "Command and Scripting Interpreter"),
            ("T1490", "Inhibit System Recovery"),
            ("T1490", "Inhibit System Recovery"),
            (None, None),
            (None, None),
            (None, None),
        ]
        for rec, (exp_id, exp_name) in zip(records, expected):
            self.assertEqual(rec["mitre_id"], exp_id)
            self.assertEqual(rec["mitre_name"], exp_name)

    def test_detect_single_char_tampering(self):
        """로그 중간 줄의 1글자만 변조해도 최초 변조 라인 번호를 정확히 탐지한다."""
        logger.log_event("monitor", file="a.txt", reason="파일 생성")
        logger.log_event("alert", file="b.txt", risk_score=85, reason="위험 점수 85 ≥ 임계값 80")
        logger.log_event("block", process="evil.exe", pid=999, risk_score=85, reason="공격 프로세스 종료 완료")
        logger.log_event("recover_done", restored=3, reason="전체 복원 완료: 3개 복원")

        # 2번째 줄의 risk_score 값 "85" → "84" (1글자 변조)
        lines = cfg.LOG_FILE.read_text(encoding="utf-8").splitlines()
        self.assertIn('"risk_score": 85', lines[1])
        lines[1] = lines[1].replace('"risk_score": 85', '"risk_score": 84', 1)
        cfg.LOG_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")

        result = logger.verify_log_chain()
        self.assertFalse(result["ok"])
        self.assertEqual(result["tampered_line"], 2)

    def test_cli_verify_log_verified_and_tampered(self):
        """main.py verify-log 명령어의 VERIFIED / TAMPERED 출력과 종료 코드를 확인한다."""
        logger.log_event("monitor", file="doc.txt", reason="파일 생성")
        logger.log_event("alert", file="doc.txt", risk_score=90, reason="위험 점수 90 ≥ 임계값 80")

        # 정상 시 VERIFIED 및 종료 코드 0
        buf = io.StringIO()
        args = cli_main.build_parser().parse_args(["verify-log"])
        with redirect_stdout(buf):
            code = args.func(args)
        self.assertEqual(code, 0)
        self.assertIn("VERIFIED", buf.getvalue())
        self.assertIn("2", buf.getvalue())

        # 1번째 줄 1글자 변조 시 TAMPERED 및 종료 코드 1
        lines = cfg.LOG_FILE.read_text(encoding="utf-8").splitlines()
        lines[0] = lines[0].replace("doc.txt", "dox.txt", 1)
        cfg.LOG_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")

        buf = io.StringIO()
        with redirect_stdout(buf):
            code = args.func(args)
        self.assertEqual(code, 1)
        self.assertIn("TAMPERED", buf.getvalue())
        self.assertIn("1", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
