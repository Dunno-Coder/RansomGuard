
"""
culprit.py — Sysmon 기반 범인 프로세스 식별 모듈

Sysmon Windows Event Log를 읽어 파일 변경 이벤트를 수집한다.

수집 이벤트:
    Event ID 11 : FileCreate
    Event ID 23 : FileDelete
    Event ID 26 : FileDeleteDetected

동작:
    1. start_watch() 호출 시 Sysmon 기록 수집 시작
    2. 최근 기록을 초기 수집
    3. 백그라운드에서 새로운 이벤트 지속 수집
    4. find() 호출 시 WATCH_DIR 내부 이벤트만 필터링
    5. WINDOW_SECONDS 이내의 이벤트만 분석
    6. 가장 많은 파일을 변경한 프로세스 반환

기존 인터페이스 유지:
    start_watch()
    find()

반환 형식:
    {
        "pid": int,
        "name": str,
        "exe": str,
        "cmdline": str,
        "evidence": str,
        "create_time": float,
        "process_guid": str
    }
"""

import os
import time
import threading
import xml.etree.ElementTree as ET

from datetime import datetime, timezone
from collections import defaultdict, deque

import psutil
import win32evtlog

import config as cfg


class CulpritFinder:

    CHANNEL = "Microsoft-Windows-Sysmon/Operational"

    # 파일 생성 및 삭제 이벤트
    FILE_EVENT_IDS = (11, 23, 26)

    # Sysmon 이벤트 XML namespace
    NS = {
        "e": "http://schemas.microsoft.com/win/2004/08/events/event"
    }

    def __init__(self):

        self.me = os.getpid()

        # 감시 폴더 경로
        self.test_dir = os.path.normcase(
            os.path.abspath(str(cfg.WATCH_DIR))
        )

        # 수집 설정
        self.poll_interval = getattr(
            cfg, "SYSMON_POLL_SECONDS", 0.5
        )

        self.lookback_seconds = getattr(
            cfg, "SYSMON_LOOKBACK_SECONDS",
            cfg.WINDOW_SECONDS
        )

        self.max_records = getattr(
            cfg, "SYSMON_MAX_RECORDS", 10000
        )

        # 최근 Sysmon 이벤트 보관
        self.records = deque(maxlen=self.max_records)

        # 마지막으로 읽은 Sysmon EventRecordID
        self.last_record_id = 0

        # 초기 수집 시작 시점의 EventRecordID
        self.startup_record_id = None

        # 스레드 제어
        self.thread = None
        self.running = False

        self.lock = threading.RLock()

        # 수집 오류 기록
        self.last_error = None

    # ==========================================================
    # 이벤트 시각 변환
    # ==========================================================

    def _event_time(self, record):

        """
        Sysmon UtcTime을 Unix timestamp로 변환한다.

        변환에 실패하면 현재 시각을 사용한다.
        """

        try:

            utc_time = record["utc_time"]

            event_datetime = datetime.strptime(
                utc_time,
                "%Y-%m-%d %H:%M:%S.%f"
            )

            return event_datetime.replace(
                tzinfo=timezone.utc
            ).timestamp()

        except (ValueError, TypeError, KeyError):

            return time.time()

    # ==========================================================
    # XML 파싱
    # ==========================================================

    def _parse_event(self, event):

        """Sysmon 이벤트 XML을 Python dict로 변환한다."""

        xml = win32evtlog.EvtRender(
            event,
            win32evtlog.EvtRenderEventXml
        )

        root = ET.fromstring(xml)

        system = root.find("e:System", self.NS)
        event_data = root.find("e:EventData", self.NS)

        if system is None or event_data is None:
            return None

        event_id = int(
            system.findtext(
                "e:EventID",
                default="0",
                namespaces=self.NS
            )
        )

        record_id = int(
            system.findtext(
                "e:EventRecordID",
                default="0",
                namespaces=self.NS
            )
        )

        fields = {}

        for item in event_data.findall("e:Data", self.NS):

            name = item.attrib.get("Name")

            if name:
                fields[name] = item.text or ""

        if event_id not in self.FILE_EVENT_IDS:
            return None

        try:
            pid = int(fields.get("ProcessId", "0"), 0)
        except ValueError:
            pid = 0

        return {
            "event_id": event_id,
            "record_id": record_id,
            "process_guid": fields.get("ProcessGuid", ""),
            "pid": pid,
            "image": fields.get("Image", ""),
            "target": fields.get("TargetFilename", ""),
            "utc_time": fields.get("UtcTime", "")
        }

    # ==========================================================
    # 파일 경로 필터링
    # ==========================================================

    def _is_target_file(self, filepath):

        """WATCH_DIR 내부의 파일인지 확인한다."""

        if not filepath:
            return False

        try:

            target = os.path.normcase(
                os.path.abspath(filepath)
            )

            common = os.path.commonpath([
                self.test_dir,
                target
            ])

            return (
                common == self.test_dir
                and target != self.test_dir
            )

        except (ValueError, OSError):
            return False

    # ==========================================================
    # 기록 저장 및 중복 방지
    # ==========================================================

    def _append_record(self, record):

        """
        최근 이벤트를 저장한다.

        EventRecordID를 기준으로 중복 저장을 방지한다.
        """

        with self.lock:

            # 이미 저장된 이벤트인지 확인
            if any(
                r["record_id"] == record["record_id"]
                for r in self.records
            ):
                return

            # 실제 이벤트 발생 시각 저장
            record["seen_at"] = self._event_time(record)

            self.records.append(record)

    def _save_record(self, record):

        """실시간 수집 이벤트 저장."""

        with self.lock:

            if record["record_id"] <= self.last_record_id:
                return

            # 감시 경로 여부와 관계없이 마지막 기록 위치 갱신
            self.last_record_id = record["record_id"]

        if self._is_target_file(record["target"]):
            self._append_record(record)

    # ==========================================================
    # Sysmon 이벤트 조회
    # ==========================================================

    def _query_events(self, xpath):

        """Windows Event Log에서 조건에 맞는 이벤트를 가져온다."""

        handle = None

        try:

            handle = win32evtlog.EvtQuery(
                self.CHANNEL,
                win32evtlog.EvtQueryChannelPath
                | win32evtlog.EvtQueryForwardDirection,
                xpath
            )

            while True:

                events = win32evtlog.EvtNext(
                    handle,
                    64,
                    1000,
                    0
                )

                if not events:
                    break

                for event in events:

                    try:

                        record = self._parse_event(event)

                        if record is not None:
                            yield record

                    finally:
                        win32evtlog.EvtClose(event)

        finally:

            if handle is not None:
                win32evtlog.EvtClose(handle)

    def _get_latest_record_id(self):

        """현재 Sysmon 이벤트 로그의 마지막 EventRecordID 조회."""

        handle = None

        try:

            handle = win32evtlog.EvtQuery(
                self.CHANNEL,
                win32evtlog.EvtQueryChannelPath
                | win32evtlog.EvtQueryReverseDirection,
                "*"
            )

            events = win32evtlog.EvtNext(
                handle,
                1,
                1000,
                0
            )

            if not events:
                return 0

            try:

                xml = win32evtlog.EvtRender(
                    events[0],
                    win32evtlog.EvtRenderEventXml
                )

                root = ET.fromstring(xml)

                return int(
                    root.findtext(
                        "e:System/e:EventRecordID",
                        default="0",
                        namespaces=self.NS
                    )
                )

            finally:
                win32evtlog.EvtClose(events[0])

        finally:

            if handle is not None:
                win32evtlog.EvtClose(handle)

    # ==========================================================
    # 초기 이벤트 수집
    # ==========================================================

    def _initial_collect(self):

        """
        최근 Sysmon 기록을 초기 수집한다.

        초기 수집 기준 EventRecordID 이후에 발생한
        이벤트는 실시간 수집 담당이므로 여기서는 제외한다.
        """

        xpath = (
            "*[System["
            "(EventID=11 or EventID=23 or EventID=26)"
            f" and TimeCreated[timediff(@SystemTime) <= "
            f"{int(self.lookback_seconds * 1000)}]"
            "]]"
        )

        max_seen_id = 0

        for record in self._query_events(xpath):

            record_id = record["record_id"]

            # 초기 수집 시작 이후에 발생한 기록 제외
            if (
                self.startup_record_id is not None
                and record_id > self.startup_record_id
            ):
                continue

            max_seen_id = max(max_seen_id, record_id)

            if self._is_target_file(record["target"]):
                self._append_record(record)

        # 최신 기록 조회에 실패했을 경우
        # 초기 수집에서 확인한 마지막 위치를 사용한다.
        if self.startup_record_id is None:

            with self.lock:
                self.last_record_id = max(
                    self.last_record_id,
                    max_seen_id
                )

    # ==========================================================
    # 실시간 이벤트 수집
    # ==========================================================

    def _collect_loop(self):

        """새로운 Sysmon 이벤트를 지속적으로 수집한다."""

        while self.running:

            try:

                if self.last_record_id == 0:

                    xpath = (
                        "*[System["
                        "(EventID=11 or EventID=23 or EventID=26)"
                        "]]"
                    )

                else:

                    xpath = (
                        "*[System["
                        "(EventID=11 or EventID=23 or EventID=26)"
                        f" and EventRecordID > {self.last_record_id}"
                        "]]"
                    )

                for record in self._query_events(xpath):

                    if not self.running:
                        break

                    self._save_record(record)

                self.last_error = None

            except Exception as exc:

                self.last_error = str(exc)

            time.sleep(self.poll_interval)

    # ==========================================================
    # 수집 시작
    # ==========================================================

    def start_watch(self):

        """의심 점수가 발생하면 Sysmon 수집을 시작한다."""

        if self.thread and self.thread.is_alive():
            return

        # 초기 수집 시작 기준
        self.startup_record_id = None

        try:

            self.last_record_id = self._get_latest_record_id()

            self.startup_record_id = self.last_record_id

            self._initial_collect()

        except Exception as exc:

            self.last_error = str(exc)

        # 초기 수집이 실패해도 실시간 수집은 시작
        self.running = True

        self.thread = threading.Thread(
            target=self._collect_loop,
            daemon=True,
            name="SysmonCulpritCollector"
        )

        self.thread.start()

    # ==========================================================
    # 프로세스 정보 조회
    # ==========================================================

    def _get_process_info(self, record):

        """
        PID와 실행 파일 경로를 대조하여 프로세스를 확인한다.

        프로세스가 종료되었거나 PID가 재사용된 경우 제외한다.
        """

        pid = record["pid"]

        if pid <= 0 or pid == self.me:
            return None

        try:

            process = psutil.Process(pid)

            exe = process.exe()

            expected = os.path.normcase(
                os.path.abspath(record["image"])
            )

            actual = os.path.normcase(
                os.path.abspath(exe)
            )

            # 실행 파일 경로 비교
            if expected != actual:
                return None

            return {
                "pid": pid,
                "name": process.name(),
                "exe": exe,
                "cmdline": " ".join(process.cmdline()),
                "create_time": process.create_time(),
                "process_guid": record["process_guid"]
            }

        except (psutil.Error, OSError):
            return None

    # ==========================================================
    # 범인 식별
    # ==========================================================

    def find(self):

        """
        최근 WINDOW_SECONDS 동안의 Sysmon 이벤트를 분석한다.

        판단 기준:
            WATCH_DIR 내부의 파일 생성 및 삭제 이벤트 수

        반환:
            프로세스 정보 dict 또는 None
        """

        # 수집 스레드가 이벤트를 처리할 시간 확보
        if self.thread and self.thread.is_alive():
            time.sleep(self.poll_interval * 2)

        # 분석 시간 범위
        cutoff = time.time() - cfg.WINDOW_SECONDS

        with self.lock:

            records = [
                r for r in self.records
                if r.get("seen_at", 0) >= cutoff
            ]

        if not records:
            return None

        # ProcessGuid별 파일 변경 기록
        groups = defaultdict(list)

        for record in records:

            guid = record["process_guid"]

            if not guid:
                continue

            if record["pid"] == self.me:
                continue

            groups[guid].append(record)

        if not groups:
            return None

        # 프로세스별 파일 변경 수 집계
        candidates = []

        for guid, events in groups.items():

            unique_files = {
                os.path.normcase(
                    os.path.abspath(record["target"])
                )
                for record in events
            }

            candidates.append((
                len(unique_files),
                len(events),
                guid,
                events
            ))

        # 변경 파일 수 우선, 이벤트 수 차순위
        candidates.sort(
            key=lambda item: (item[0], item[1]),
            reverse=True
        )

        # 1순위 프로세스가 종료되었다면 다음 후보 확인
        for unique_count, event_count, guid, events in candidates:

            process_info = self._get_process_info(events[-1])

            if process_info is not None:
                break

        else:
            return None

        # 이벤트 유형별 집계
        event_counts = defaultdict(int)

        for record in events:
            event_counts[record["event_id"]] += 1

        # 최종 증거
        evidence = (
            f"Sysmon ProcessGuid={guid}, "
            f"대상 파일 {unique_count}개, "
            f"이벤트 {event_count}건 "
            f"(생성/덮어쓰기: {event_counts[11]}, "
            f"삭제: {event_counts[23] + event_counts[26]})"
        )

        process_info["evidence"] = evidence

        return process_info
