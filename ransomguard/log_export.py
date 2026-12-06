"""Publish local RansomGuard logs to an operator-provided shared folder."""

import os
import tempfile
import threading


_COPY_BUFFER = 256 * 1024
_POLL_SECONDS = 2.0


def _version(info):
    if info is None:
        return None
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def _file_info(path):
    try:
        return path.stat()
    except FileNotFoundError:
        return None


def _complete_log_size(source, size):
    """Avoid publishing a JSONL line that the logger is still writing."""
    end = size
    while end:
        start = max(0, end - _COPY_BUFFER)
        source.seek(start)
        newline = source.read(end - start).rfind(b"\n")
        if newline != -1:
            return start + newline + 1
        end = start
    return 0


def _replace_file(destination, source, size):
    staged = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=str(destination.parent), prefix=".rg-log-", suffix=".tmp", delete=False
        ) as output:
            staged = output.name
            if source is None:
                output.write(b"[]\n")
            else:
                source.seek(0)
                while size:
                    chunk = source.read(min(_COPY_BUFFER, size))
                    if not chunk:
                        raise OSError("원본 로그가 복사 중에 변경됐습니다.")
                    output.write(chunk)
                    size -= len(chunk)
        os.replace(staged, destination)
        staged = None
    finally:
        if staged is not None:
            try:
                os.unlink(staged)
            except FileNotFoundError:
                pass


class LogExporter:
    def __init__(self, destination, log_file, blocklist_file, ui):
        self.destination = destination
        self.log_file = log_file
        self.blocklist_file = blocklist_file
        self.ui = ui
        self.versions = {}
        self.problem = None
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._run, name="RansomGuardLogExporter", daemon=True)

    def start(self):
        self.thread.start()

    def close(self):
        self.stopped.set()
        if self.thread.is_alive():
            self.thread.join(timeout=_POLL_SECONDS)

    def _run(self):
        while True:
            self.sync()
            if self.stopped.wait(_POLL_SECONDS):
                # Flush events written just before a normal shutdown.
                self.sync()
                break

    def sync(self):
        problem = None
        for source in (self.log_file, self.blocklist_file):
            try:
                self._sync_file(source)
            except OSError as exc:
                problem = f"{source.name}: {exc}"
        if problem != self.problem:
            if problem:
                self.ui.warn("호스트 로그 전송 대기", problem)
            else:
                self.ui.event("ok", "호스트 로그 전송", "공유폴더 연결 복구")
            self.problem = problem

    def _sync_file(self, source):
        destination = self.destination / source.name
        if os.path.normcase(os.path.abspath(source)) == os.path.normcase(os.path.abspath(destination)):
            raise OSError("공유폴더는 RansomGuard의 로컬 로그 폴더와 분리해야 합니다.")

        if os.path.samefile(source.parent, destination.parent):
            raise OSError("공유폴더는 RansomGuard의 로컬 로그 폴더와 분리해야 합니다.")

        destination_info = _file_info(destination)
        destination_version = _version(destination_info)
        try:
            handle = source.open("rb")
        except FileNotFoundError:
            if source == self.blocklist_file and (
                destination_version is None
                or self.versions.get(source) != (None, destination_version)
            ):
                _replace_file(destination, None, 0)
                self.versions[source] = (None, _version(destination.stat()))
            return

        with handle:
            info = os.fstat(handle.fileno())
            if destination_info is not None and info.st_ino and os.path.samestat(info, destination_info):
                raise OSError("원본 로그와 공유 로그가 동일한 파일입니다.")
            revision = _version(info)
            if destination_version is not None and self.versions.get(source) == (revision, destination_version):
                return
            size = info.st_size
            if source == self.log_file:
                size = _complete_log_size(handle, size)
            _replace_file(destination, handle, size)
            self.versions[source] = (revision, _version(destination.stat()))
