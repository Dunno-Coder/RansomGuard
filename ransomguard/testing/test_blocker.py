"""
test_blocker.py — Suspend-First 채증 순서 및 LOLBins 분기 처리 단위 테스트

실행:
  python -m unittest ransomguard.testing.test_blocker -v
"""

import json
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import psutil

from ransomguard import blocker
from ransomguard import config as cfg
from ransomguard import logger


class TestBlockerSuspendFirstAndLolbins(unittest.TestCase):
    def setUp(self):
        self._orig_blocklist = cfg.BLOCKLIST_FILE
        self._orig_log = cfg.LOG_FILE
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        cfg.BLOCKLIST_FILE = self.tmp_dir / "blocked_processes.json"
        cfg.LOG_FILE = self.tmp_dir / "log.jsonl"
        logger._cache_file = None
        logger._cache_size = -1
        logger._cache_hash = logger.GENESIS_HASH
        self._spawned = []

    def tearDown(self):
        for proc in self._spawned:
            if proc.poll() is None:
                try:
                    ps = psutil.Process(proc.pid)
                    ps.resume()
                except psutil.Error:
                    pass
                proc.kill()
                proc.wait(timeout=3)
        cfg.BLOCKLIST_FILE = self._orig_blocklist
        cfg.LOG_FILE = self._orig_log
        self._tmp.cleanup()

    def _spawn(self, args):
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._spawned.append(p)
        # 프로세스 초기화 대기
        time.sleep(0.15)
        return p

    def test_suspend_first_then_describe_then_kill(self):
        """부모+자식 일괄 suspend() → 채증(_describe) → 일괄 kill() 순서를 검증한다."""
        script = self.tmp_dir / "child_spawner.py"
        script.write_text(
            "import subprocess, sys, time\n"
            "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        sub = self._spawn([sys.executable, str(script)])
        time.sleep(0.3)  # 자식 프로세스 생성 대기

        ps_proc = psutil.Process(sub.pid)
        culprit = {
            "pid": sub.pid,
            "name": ps_proc.name(),
            "exe": ps_proc.exe(),
            "create_time": ps_proc.create_time(),
        }

        b = blocker.Blocker(dry_run=False)
        call_order = []
        status_at_describe = []

        orig_suspend = b._suspend_tree
        orig_describe = b._describe
        orig_kill = b._kill_targets

        def wrapped_suspend(proc):
            call_order.append("suspend_tree")
            return orig_suspend(proc)

        def wrapped_describe(proc):
            call_order.append("describe")
            status_at_describe.append(proc.status())
            return orig_describe(proc)

        def wrapped_kill(targets, root_pid=None):
            call_order.append("kill_targets")
            return orig_kill(targets, root_pid=root_pid)

        b._suspend_tree = wrapped_suspend
        b._describe = wrapped_describe
        b._kill_targets = wrapped_kill

        killed = b.block(culprit, score=90)
        self.assertTrue(killed)
        self.assertEqual(call_order, ["suspend_tree", "describe", "kill_targets"])
        # 채증 시점에 프로세스가 이미 suspend(stopped) 상태였는지 확인
        self.assertEqual(status_at_describe, [psutil.STATUS_STOPPED])

    def test_python_script_block_does_not_block_python_exe(self):
        """
        python.exe 로 실행한 테스트 스크립트를 차단했을 때:
        1) blocked_processes.json 에 block_type='script_or_cmdline_hash' 와 스크립트 SHA-256 이 등록되고,
           python.exe 자체(경로/바이너리 해시)는 등록되지 않는다.
        2) 정상 python.exe + 다른 정상 스크립트는 재실행 감시에 걸리지 않고 계속 실행된다.
        3) 차단된 스크립트를 다시 실행하면 재실행 감시에 의해 즉시 종료된다.
        """
        evil_script = self.tmp_dir / "evil_sim.py"
        evil_script.write_text("# evil test script\nimport time\ntime.sleep(30)\n", encoding="utf-8")

        benign_script = self.tmp_dir / "benign_app.py"
        benign_script.write_text("# benign script\nimport time\ntime.sleep(30)\n", encoding="utf-8")

        evil_sub = self._spawn([sys.executable, str(evil_script)])
        ps_evil = psutil.Process(evil_sub.pid)
        culprit = {
            "pid": evil_sub.pid,
            "name": ps_evil.name(),
            "exe": ps_evil.exe(),
            "create_time": ps_evil.create_time(),
        }

        b = blocker.Blocker(dry_run=False)
        self.assertTrue(b.block(culprit, score=95))

        entries = json.loads(cfg.BLOCKLIST_FILE.read_text(encoding="utf-8"))
        self.assertEqual(len(entries), 1)
        entry = entries[0]

        python_exe_hash = blocker._sha256(Path(ps_evil.exe()))
        evil_script_hash = blocker._sha256(evil_script)

        # 핵심 검증: python.exe 바이너리가 아니라 스크립트 파일 해시로 등록됨
        self.assertEqual(entry["block_type"], blocker.BLOCK_TYPE_SCRIPT_OR_CMDLINE)
        self.assertEqual(entry["target"], str(evil_script.resolve()))
        self.assertEqual(entry["sha256"], evil_script_hash)
        self.assertNotEqual(entry["sha256"], python_exe_hash)
        self.assertNotEqual(Path(entry["target"]).name.lower(), "python.exe")

        # 정상 python.exe + benign_app.py 는 차단되지 않아야 함 (Self-DoS 방지)
        benign_sub = self._spawn([sys.executable, str(benign_script)])
        b._check_relaunch(benign_sub.pid)
        self.assertIsNone(benign_sub.poll(), "정상 python.exe 스크립트가 잘못 차단되었습니다")

        # 차단된 evil_sim.py 재실행 시 즉시 차단되어야 함
        relaunch_sub = self._spawn([sys.executable, str(evil_script)])
        b._check_relaunch(relaunch_sub.pid)
        relaunch_sub.wait(timeout=3)
        self.assertIsNotNone(relaunch_sub.poll(), "차단된 스크립트 재실행이 막히지 않았습니다")

    def test_lolbin_inline_cmdline_and_bare_interpreter(self):
        """스크립트 파일이 없는 LOLBins 인라인 실행은 정규화 cmdline 해시로, 단독 실행은 차단 키 제외."""
        inline_sub = self._spawn([sys.executable, "-c", "import time; time.sleep(30)"])
        ps_inline = psutil.Process(inline_sub.pid)
        culprit = {
            "pid": inline_sub.pid,
            "name": ps_inline.name(),
            "exe": ps_inline.exe(),
            "create_time": ps_inline.create_time(),
        }

        b = blocker.Blocker(dry_run=False)
        self.assertTrue(b.block(culprit, score=88))

        entries = json.loads(cfg.BLOCKLIST_FILE.read_text(encoding="utf-8"))
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry["block_type"], blocker.BLOCK_TYPE_SCRIPT_OR_CMDLINE)
        self.assertTrue(entry["target"].startswith("cmdline:"))
        self.assertIsNone(entry["size"])
        self.assertNotEqual(entry["sha256"], blocker._sha256(Path(ps_inline.exe())))

        # 인자 없는 단독 인터프리터는 정규화 시 None (Self-DoS 방지)
        self.assertIsNone(blocker._normalize_cmdline(["python.exe"]))
        self.assertIsNone(blocker._normalize_cmdline(["C:\\Windows\\System32\\cmd.exe"]))

    def test_lolbins_set_and_binary_hash_classification(self):
        """LOLBINS 정의, 일반 바이너리 binary_hash 분기, 레거시 항목 호환성을 확인한다."""
        expected_lolbins = {
            "python.exe", "pythonw.exe", "powershell.exe",
            "cmd.exe", "wscript.exe", "cscript.exe",
        }
        self.assertTrue(expected_lolbins.issubset(blocker.LOLBINS))
        for name in expected_lolbins:
            self.assertTrue(blocker._is_lolbin(f"C:\\tools\\{name}"))
        self.assertFalse(blocker._is_lolbin("C:\\malware\\ransom.exe"))

        # 일반 실행 파일은 binary_hash 로 분류
        fake_bin = self.tmp_dir / "ransom.exe"
        fake_bin.write_bytes(b"MZ_FAKE_BINARY_CONTENT")
        ident = blocker._resolve_block_identity(proc=None, exe_path=fake_bin, cmdline=[str(fake_bin)])
        self.assertEqual(ident["block_type"], blocker.BLOCK_TYPE_BINARY)
        self.assertEqual(ident["target"], str(fake_bin.resolve()))
        self.assertEqual(ident["sha256"], blocker._sha256(fake_bin))

        # 기존(레거시) block_type 없는 항목 호환성 확인
        self.assertEqual(
            blocker._entry_block_type({"exe": "C:\\Python311\\python.exe", "target": "C:\\a.py"}),
            blocker.BLOCK_TYPE_SCRIPT_OR_CMDLINE,
        )
        self.assertEqual(
            blocker._entry_block_type({"exe": "C:\\evil\\locker.exe", "target": "C:\\evil\\locker.exe"}),
            blocker.BLOCK_TYPE_BINARY,
        )


if __name__ == "__main__":
    unittest.main()
