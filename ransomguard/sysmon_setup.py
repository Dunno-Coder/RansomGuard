"""
sysmon_setup.py — 범인 찾기에 필요한 기록 규칙을 Sysmon 에 적용한다 (python main.py sysmon)

왜 필요한가?
  범인 찾기(culprit.py)는 Sysmon 이 남긴 "어떤 프로세스가 test_files 의 파일을 썼나" 기록을 읽는다.
  Sysmon 은 기본 상태로는 이런 파일 기록을 남기지 않으므로, 무엇을 기록할지 규칙을 알려 줘야 한다.

왜 규칙을 파일로 두지 않고 코드 안에 두나?
  Sysmon 은 규칙을 XML 파일로만 받는다. 하지만 그 파일은 설치할 때 한 번 읽힐 뿐이고,
  Sysmon 은 받은 규칙을 Windows 안(레지스트리)에 따로 저장해 두고 쓴다.
  그래서 프로젝트 폴더에 설정 파일을 남겨 둘 필요가 없다.
  → 적용할 때만 임시 폴더에 잠깐 만들어 Sysmon 에 넘기고, 끝나면 바로 지운다.
  덤으로, 감시 폴더 경로를 config.py 에서 가져오므로 프로젝트 위치가 바뀌어도 규칙이 저절로 맞는다.

무엇을 기록하나?
  - 이벤트 11 (FileCreate): test_files 안의 파일 생성·덮어쓰기 — 랜섬웨어가 내용을 바꾸는 순간
  - 이벤트 26 (FileDeleteDetected): test_files 안의 파일 삭제
  범위를 test_files 로 좁히는 이유: PC 전체를 기록하면 초당 수백 건이 쌓여 범인 찾기가 느려진다.
  삭제를 23(FileDelete)이 아니라 26으로 받는 이유: 23은 지운 파일의 사본을 C:\\Sysmon 에 보관해
  시험할 때마다 디스크가 찬다. 26은 "누가 지웠다"는 기록만 남긴다.
"""

import os
import subprocess
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

import psutil

from . import config as cfg
from . import ui

SERVICE_NAMES = ("Sysmon64", "Sysmon")


def build_rules():
    """Sysmon 에 넘길 규칙(XML 문자열)을 만든다. 감시 폴더 경로는 config.py 에서 가져온다."""
    folder = escape(str(cfg.WATCH_DIR.resolve()) + "\\")
    return f"""<Sysmon schemaversion="4.90">
  <EventFiltering>
    <RuleGroup name="RansomGuard file create" groupRelation="or">
      <FileCreate onmatch="include">
        <TargetFilename condition="begin with">{folder}</TargetFilename>
      </FileCreate>
    </RuleGroup>
    <RuleGroup name="RansomGuard file delete" groupRelation="or">
      <FileDeleteDetected onmatch="include">
        <TargetFilename condition="begin with">{folder}</TargetFilename>
      </FileDeleteDetected>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
"""


def installed_exe():
    """이미 설치된 Sysmon 의 실행 파일 경로. 설치돼 있지 않으면 None."""
    for name in SERVICE_NAMES:
        try:
            path = psutil.win_service_get(name).binpath().strip('"')
        except psutil.Error:
            continue
        if path and Path(path).is_file():
            return Path(path)
    return None


def apply(exe=None):
    """
    규칙을 Sysmon 에 적용한다.
      - Sysmon 이 이미 설치돼 있으면: 규칙만 바꾼다 (-c)
      - 설치돼 있지 않으면: exe(내려받은 Sysmon64.exe)로 설치하면서 규칙을 넣는다 (-i)
    돌려주는 값: Sysmon 의 종료 코드 (0 이면 성공)
    """
    current = installed_exe()
    if current:
        command = [str(current), "-c"]
        action = "규칙 갱신"
    else:
        if exe is None or not Path(exe).is_file():
            raise FileNotFoundError(
                "Sysmon 이 설치돼 있지 않습니다. 내려받은 Sysmon64.exe 경로를 --exe 로 알려 주세요.")
        command = [str(exe), "-accepteula", "-i"]
        action = "설치"

    # 임시 폴더에 규칙 파일을 잠깐 만든다. delete=False 인 이유: Windows 에서는 열려 있는 파일을
    # 다른 프로그램(Sysmon)이 읽을 수 없으므로, 먼저 닫고 넘긴 뒤 직접 지운다.
    tmp = tempfile.NamedTemporaryFile("w", suffix=".xml", prefix="ransomguard_sysmon_",
                                      encoding="utf-8", delete=False)
    try:
        with tmp:
            tmp.write(build_rules())
        ui.event("info", "Sysmon", f"{action}: {command[0]}")
        result = subprocess.run(command + [tmp.name])
        return result.returncode
    finally:
        os.unlink(tmp.name)   # 성공하든 실패하든 임시 파일은 남기지 않는다
