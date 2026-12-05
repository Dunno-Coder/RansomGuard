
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

from . import config as cfg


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
        try:
            me_proc = psutil.Process(self.me)
            self._protected_pids = {0, 4, self.me} | {p.pid for p in me_proc.parents()}
        except psutil.Error:
            self._protected_pids = {0, 4, self.me}

        # 감시 폴더 경로
        self.test_dir = os.path.normcase(
            os.path.abspath(str(cfg.WATCH_DIR))
        )
        self.base_dir = os.path.normcase(
            os.path.abspath(str(cfg.BASE_DIR))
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

        # psutil I/O 폴백용 최근 쓰기 바이트 스냅샷: (timestamp, {(pid, create_time): write_bytes})
        self._io_snapshots = deque(maxlen=60)
        self._io_lock = threading.Lock()

        # 마지막으로 읽은 Sysmon EventRecordID
        self.last_record_id = 0

        # 초기 수집 시작 시점의 EventRecordID
        self.startup_record_id = None

        # 스레드 제어
        self.thread = None
        self.running = False

        self.lock = threading.RLock()
        self._poll_lock = threading.Lock()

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
                        event.Close()

        finally:

            if handle is not None:
                handle.Close()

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
                events[0].Close()

        finally:

            if handle is not None:
                handle.Close()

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

    def _poll_once(self):

        """현재 시점까지 새로 쌓인 Sysmon 이벤트를 동기 1회 즉시 조회한다."""

        with self._poll_lock:
            try:
                with self.lock:
                    last_id = self.last_record_id

                if last_id == 0:
                    xpath = (
                        "*[System["
                        "(EventID=11 or EventID=23 or EventID=26)"
                        "]]"
                    )
                else:
                    xpath = (
                        "*[System["
                        "(EventID=11 or EventID=23 or EventID=26)"
                        f" and EventRecordID > {last_id}"
                        "]]"
                    )

                for record in self._query_events(xpath):
                    self._save_record(record)

                self.last_error = None

            except Exception as exc:
                self.last_error = str(exc)

    def _is_protected(self, pid, name=""):
        """Windows 핵심 프로세스, 탐지 엔진 자신 및 부모 프로세스는 범인 후보에서 제외한다."""
        if pid <= 0 or pid in self._protected_pids:
            return True
        if name and name.lower() in cfg.PROTECTED_PROCESS_NAMES:
            return True
        return False

    def _snapshot_io(self):
        """현재 실행 중인 비보호 프로세스들의 누적 write_bytes 스냅샷을 기록한다."""
        snap = {}
        for proc in psutil.process_iter(["pid", "name", "create_time"]):
            try:
                info = proc.info
                pid = info["pid"]
                if self._is_protected(pid, info.get("name") or ""):
                    continue
                ct = info.get("create_time")
                if ct is None:
                    continue
                io_c = proc.io_counters()
                snap[(pid, ct)] = io_c.write_bytes
            except (psutil.Error, OSError):
                continue
        with self._io_lock:
            self._io_snapshots.append((time.time(), snap))
        return snap

    def _collect_loop(self):

        """새로운 Sysmon 이벤트를 지속적으로 수집한다."""

        while self.running:
            self._poll_once()
            self._snapshot_io()
            time.sleep(self.poll_interval)

    # ==========================================================
    # 수집 시작
    # ==========================================================

    def start_watch(self):

        """의심 점수가 발생하면 Sysmon 수집을 시작한다."""

        if self.thread and self.thread.is_alive():
            return

        # psutil I/O 폴백 기준선 확보 (Sysmon 미탐 시 최근 쓰기 급증량 계산에 사용)
        self._snapshot_io()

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
    # psutil I/O 폴백 범인 식별 (r+b 덮어쓰기 등 Sysmon 미탐 보완)
    # ==========================================================

    def _find_via_psutil(self):
        """
        Sysmon Event 11/26 에서 범인을 찾지 못했을 때(--partial 의 r+b 덮어쓰기 등)
        psutil io_counters().write_bytes 및 open_files() 폴백으로 범인을 추적한다.

        오차단(False Kill) 및 지연 방지 원칙:
          - Windows 핵심 프로세스, 탐지 엔진 자신·부모 프로세스는 제외한다.
          - WATCH_DIR·워크스페이스와 무관한 일반 프로세스(Chrome, VS Code 등)는
            쓰기량만으로 절대 차단 대상으로 선정하지 않는다.
          - 워크스페이스 연관 프로세스 중 활성 쓰기 후보가 잡히면 즉시 반환해
            불필요한 전체 open_files() 순회 지연을 제거한다.
          - 워크스페이스 외부 프로세스는 WATCH_DIR 내부 파일 핸들(open_files)이
            직접 확인된 경우에만 범인으로 인정한다.
        """
        now = time.time()
        cutoff = now - cfg.WINDOW_SECONDS

        # WINDOW_SECONDS 이내의 가장 오래된 I/O 기준선 스냅샷 선택
        with self._io_lock:
            baseline_snap = None
            for ts, snap in self._io_snapshots:
                if ts >= cutoff:
                    baseline_snap = snap
                    break
            if baseline_snap is None and self._io_snapshots:
                baseline_snap = self._io_snapshots[-1][1]

        # 기준선이 전혀 없으면 짧은 구간(0.1s) 델타를 즉석 측정한다
        if baseline_snap is None:
            baseline_snap = self._snapshot_io()
            time.sleep(0.1)

        workspace_candidates = []  # (write_delta, proc_obj, info_dict)
        external_active = []       # (write_delta, proc_obj, info_dict) — open_files 직접 확인 전용

        for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "create_time"]):
            try:
                info = proc.info
                pid = info["pid"]
                name = info.get("name") or ""
                if self._is_protected(pid, name):
                    continue
                exe = info.get("exe") or proc.exe()
                if not exe:
                    continue
                ct = info.get("create_time") or proc.create_time()
                cmdline_list = info.get("cmdline") or []
                cmdline = " ".join(cmdline_list)

                # 최근 쓰기 바이트 급증량 계산 (빠른 커널 카운터 조회, 블로킹 없음)
                write_delta = 0
                try:
                    cur_write = proc.io_counters().write_bytes
                    key = (pid, ct)
                    if key in baseline_snap:
                        write_delta = max(0, cur_write - baseline_snap[key])
                    elif ct >= cutoff:
                        write_delta = cur_write
                except (psutil.Error, OSError):
                    continue

                if write_delta < 1024:
                    continue

                in_workspace = False
                cmd_norm = os.path.normcase(cmdline)
                if self.test_dir in cmd_norm or self.base_dir in cmd_norm:
                    in_workspace = True
                else:
                    try:
                        cwd_norm = os.path.normcase(os.path.abspath(proc.cwd()))
                        if cwd_norm == self.test_dir or cwd_norm == self.base_dir:
                            in_workspace = True
                    except (psutil.Error, OSError):
                        pass

                proc_dict = {
                    "pid": pid,
                    "name": name,
                    "exe": exe,
                    "cmdline": cmdline,
                    "create_time": ct,
                    "process_guid": "",
                }

                if in_workspace:
                    workspace_candidates.append((write_delta, proc, proc_dict))
                elif write_delta >= 4096 and ct >= cutoff:
                    # 최근 윈도우 내 새로 뜬 외부 프로세스만 WATCH_DIR 핸들 확인 후보에 올림
                    external_active.append((write_delta, proc, proc_dict))
            except (psutil.Error, OSError):
                continue

        workspace_candidates.sort(key=lambda item: item[0], reverse=True)
        external_active.sort(key=lambda item: item[0], reverse=True)

        # 최우선(1순위): WATCH_DIR 내 열린 파일 핸들(open_files)을 직접 보유한 프로세스.
        # cwd==BASE_DIR 인 무관 프로세스(예: Streamlit 대시보드)보다 실제 WATCH_DIR 핸들을
        # 연 프로세스(외부 공격자 포함)를 먼저 판정한다.
        open_hits = []
        seen_pids = set()
        for w_delta, proc, proc_dict in workspace_candidates[:3] + external_active[:3]:
            if proc_dict["pid"] in seen_pids:
                continue
            seen_pids.add(proc_dict["pid"])
            try:
                matched = [of.path for of in proc.open_files() if self._is_target_file(of.path)]
            except (psutil.Error, OSError):
                matched = []
            if matched:
                open_hits.append((len(matched), w_delta, proc_dict))

        if open_hits:
            open_hits.sort(key=lambda item: (item[0], item[1]), reverse=True)
            cnt, w_delta, best = open_hits[0]
            best["evidence"] = (
                f"psutil 폴백(open_files): {cfg.WATCH_DIR.name}/ 내 열린 파일 "
                f"{cnt}개, 최근 쓰기 +{w_delta:,}B"
            )
            return best

        # 2순위: open_files 순간 포착이 안 된 경우 워크스페이스·감시경로 연관 활성 쓰기 후보 선택
        if workspace_candidates:
            w_delta, _, best = workspace_candidates[0]
            best["evidence"] = (
                f"psutil 폴백(I/O 급증 · 작업폴더): 최근 쓰기 +{w_delta:,}B"
            )
            return best

        # 확실한 연관 근거가 없으면 정상 프로세스 오차단(False Kill) 방지를 위해 None 반환
        return None

    # ==========================================================
    # 범인 식별
    # ==========================================================

    def find(self):

        """
        최근 WINDOW_SECONDS 동안의 Sysmon 이벤트를 분석한다.
        Sysmon 에서 범인을 찾지 못하면(--partial 의 r+b 덮어쓰기 등)
        psutil open_files() / io_counters() 폴백으로 범인을 추적한다.

        반환:
            프로세스 정보 dict 또는 None
        """

        # 1초 sleep 없이 호출 즉시 동기 1회 Sysmon 조회로 최신 이벤트를 반영한다
        self._poll_once()

        # 분석 시간 범위
        cutoff = time.time() - cfg.WINDOW_SECONDS

        with self.lock:

            records = [
                r for r in self.records
                if r.get("seen_at", 0) >= cutoff
            ]

        if not records:
            return self._find_via_psutil()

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
            return self._find_via_psutil()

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
            return self._find_via_psutil()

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
