"""Identify processes using built-in Windows file audit records."""

import ntpath
import os
import time
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime
from functools import lru_cache

import psutil
import pywintypes
import win32api
import win32evtlog
import win32file

from . import config as cfg


CHANNEL = "Security"
EVENT_ID = "4663"
# WriteData/AddFile, AppendData/AddSubdirectory, DeleteChild and Delete.
CHANGE_MASK = 0x10046
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
FLAGS = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
MAX_QUERY_EVENTS = 4096


@lru_cache(maxsize=1)
def _device_drives():
    drives = []
    try:
        drive_roots = win32api.GetLogicalDriveStrings().split("\0")
    except pywintypes.error:
        return ()
    for root in filter(None, drive_roots):
        drive = root.rstrip("\\")
        try:
            mapping = win32file.QueryDosDevice(drive).split("\0", 1)[0]
        except pywintypes.error:
            continue
        if mapping:
            drives.append((ntpath.normcase(mapping).rstrip("\\"), ntpath.normcase(drive)))
    return tuple(sorted(drives, key=lambda item: -len(item[0])))


def normalize_path(path):
    path = ntpath.normcase(path)
    for prefix in ("\\\\?\\", "\\??\\"):
        if path.startswith(prefix):
            path = path[len(prefix):]
            if path.startswith("unc\\"):
                path = "\\\\" + path[4:]
            break
    if path.startswith("\\device\\"):
        for device, drive in _device_drives():
            if path.startswith(device + "\\"):
                path = drive + path[len(device):]
                break
    return ntpath.normpath(path)


def parse_audit_record(xml):
    try:
        root = ET.fromstring(xml)
        if root.findtext("e:System/e:EventID", namespaces=NS) != EVENT_ID:
            return None
        fields = {node.get("Name"): node.text or ""
                  for node in root.findall("e:EventData/e:Data", NS)}
        if fields.get("ObjectType") != "File" or not int(fields["AccessMask"], 0) & CHANGE_MASK:
            return None
        target = normalize_path(fields["ObjectName"])
        image = normalize_path(fields["ProcessName"])
        if not ntpath.isabs(target) or not ntpath.isabs(image):
            return None
        stamp = root.find("e:System/e:TimeCreated", NS).get("SystemTime")
        if not stamp or not stamp.endswith("Z"):
            return None
        seconds, _, fraction = stamp[:-1].partition(".")
        occurred = datetime.fromisoformat(f"{seconds}.{fraction[:6]:0<6}+00:00").timestamp()
        return {
            "target": target,
            "image": image,
            "pid": int(fields["ProcessId"], 0),
            "occurred": occurred,
        }
    except (ET.ParseError, AttributeError, KeyError, ValueError):
        return None


def read_audit_records(folder, seconds):
    """Return recent writes from this protection folder and its descendants."""
    watched = normalize_path(str(folder)).rstrip("\\") + "\\"
    millis = max(1, int(seconds * 1000))
    query = f"*[System[(EventID={EVENT_ID}) and TimeCreated[timediff(@SystemTime) <= {millis}]]]"
    records = []
    handle = win32evtlog.EvtQuery(CHANNEL, FLAGS, query)
    try:
        for _ in range(MAX_QUERY_EVENTS // 64):
            try:
                batch = win32evtlog.EvtNext(handle, 64, 100, 0)
            except pywintypes.error as exc:
                if exc.winerror in (259, 1460):
                    break
                raise
            if not batch:
                break
            try:
                for event in batch:
                    record = parse_audit_record(win32evtlog.EvtRender(event, win32evtlog.EvtRenderEventXml))
                    if record and record["target"].startswith(watched) and record["target"] != watched[:-1]:
                        records.append(record)
            finally:
                for event in batch:
                    event.Close()
    finally:
        handle.Close()
    return records


class AuditCulpritFinder:
    def __init__(self):
        self.me = os.getpid()
        self.last_error = None

    def find(self, related_paths, trigger_paths):
        """Match actions against watchdog's changed paths and confirm live process identity."""
        self.last_error = None
        paths = {normalize_path(path) for path in related_paths}
        trigger = {normalize_path(path) for path in trigger_paths}
        if not paths:
            self.last_error = "대조할 파일 변경 경로가 없습니다."
            return None
        groups = defaultdict(list)
        saw_folder_events = False
        for delay in (0, 0.15, 0.30):
            if delay:
                time.sleep(delay)
            try:
                records = read_audit_records(cfg.WATCH_DIR, cfg.WINDOW_SECONDS)
            except (pywintypes.error, OSError) as exc:
                self.last_error = f"Windows 보안 로그를 읽을 수 없습니다: {exc}"
                return None
            saw_folder_events = saw_folder_events or bool(records)
            for record in records:
                pid = record["pid"]
                if pid > 4 and pid != self.me and record["target"] in paths:
                    groups[(pid, normalize_path(record["image"]))].append(record)
            matching = any(record["target"] in trigger for events in groups.values() for record in events)
            if matching:
                break
            groups.clear()

        if not groups:
            self.last_error = (
                "이벤트 4663은 있지만 경보 파일을 변경한 차단 가능 PID와 연결되지 않았습니다."
                if saw_folder_events else "보호 폴더의 쓰기·삭제 이벤트 4663이 없습니다. 감사 설정을 확인하세요."
            )
            return None

        ranked = sorted(groups.values(), key=self._file_count, reverse=True)
        events = ranked[0]
        if not any(record["target"] in trigger for record in events):
            self.last_error = "최다 변경 후보가 경보를 유발한 파일 경로와 일치하지 않습니다."
            return None
        if len(ranked) > 1 and self._file_count(events) == self._file_count(ranked[1]):
            self.last_error = "동일한 수의 파일을 변경한 프로세스 후보가 여러 개입니다."
            return None

        record = events[0]
        try:
            process = psutil.Process(record["pid"])
            exe = process.exe()
            created_at = process.create_time()
            if (normalize_path(exe) != normalize_path(record["image"])
                    or created_at > min(event["occurred"] for event in events)):
                self.last_error = "감사 기록과 현재 프로세스의 경로 또는 생성 시각이 일치하지 않습니다."
                return None
            return {
                "pid": record["pid"],
                "name": process.name(),
                "exe": exe,
                "cmdline": " ".join(process.cmdline()),
                "create_time": created_at,
                "evidence": f"Windows Security 4663 · 변경 경로 {self._file_count(events)}개 일치 · 기록 {len(events)}건",
            }
        except psutil.NoSuchProcess:
            self.last_error = "감사 기록에 일치한 프로세스가 이미 종료됐습니다."
        except psutil.AccessDenied:
            self.last_error = "감사 기록에 일치한 프로세스의 정보를 읽을 권한이 없습니다."
        except (psutil.Error, OSError):
            self.last_error = "감사 기록에 일치한 프로세스의 정보를 확인할 수 없습니다."
        return None

    @staticmethod
    def _file_count(events):
        return len({record["target"] for record in events})
