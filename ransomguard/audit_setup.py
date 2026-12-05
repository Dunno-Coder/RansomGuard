"""Enable file-change auditing for the RansomGuard protection folder."""

import os
from pathlib import Path
import stat
import subprocess
import tempfile
import time

import win32api
import win32con
import win32security as security

from .security_audit import CHANGE_MASK, normalize_path, read_audit_records


FILE_SYSTEM_AUDIT_GUID = "{0CCE921D-69AE-11D9-BED3-505054503030}"


def configure_file_audit(folder):
    attributes = folder.lstat().st_file_attributes
    if not folder.is_dir() or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("보호 폴더는 로컬의 일반 디렉터리여야 합니다.")
    privilege = security.LookupPrivilegeValue(None, security.SE_SECURITY_NAME)
    flags = win32con.TOKEN_ADJUST_PRIVILEGES | win32con.TOKEN_QUERY
    token = security.OpenProcessToken(win32api.GetCurrentProcess(), flags)
    try:
        previous = security.AdjustTokenPrivileges(token, False, [(privilege, security.SE_PRIVILEGE_ENABLED)])
        try:
            enabled = dict(security.GetTokenInformation(token, security.TokenPrivileges)).get(privilege, 0)
            if not enabled & security.SE_PRIVILEGE_ENABLED:
                raise PermissionError("보안 감사 권한이 필요합니다. 관리자 터미널을 사용하세요.")
            _add_folder_rule(folder)
        finally:
            if previous:
                security.AdjustTokenPrivileges(token, False, previous)
    finally:
        token.Close()

    auditpol = Path(os.environ["SystemRoot"]) / "System32" / "auditpol.exe"
    subprocess.run(
        [str(auditpol), "/set", f"/subcategory:{FILE_SYSTEM_AUDIT_GUID}", "/success:enable"], check=True
    )


def _add_folder_rule(folder):
    sacl_flag = security.SACL_SECURITY_INFORMATION
    file_type = security.SE_FILE_OBJECT
    descriptor = security.GetNamedSecurityInfo(str(folder), file_type, sacl_flag)
    acl = descriptor.GetSecurityDescriptorSacl()
    if acl is None:
        acl = security.ACL()
    sid = security.CreateWellKnownSid(security.WinWorldSid, None)
    flags = security.CONTAINER_INHERIT_ACE | security.OBJECT_INHERIT_ACE
    expected = ((security.SYSTEM_AUDIT_ACE_TYPE, flags | security.SUCCESSFUL_ACCESS_ACE_FLAG),
                CHANGE_MASK, sid)
    if any(acl.GetAce(index) == expected for index in range(acl.GetAceCount())):
        return
    acl.AddAuditAccessAceEx(security.ACL_REVISION_DS, flags, CHANGE_MASK, sid, True, False)
    security.SetNamedSecurityInfo(str(folder), file_type, sacl_flag, None, None, None, acl)


def probe_file_audit(folder):
    # Only create and remove a uniquely named file owned by this probe.
    probe = None
    try:
        with tempfile.NamedTemporaryFile(dir=str(folder), prefix="rg_audit_", suffix=".tmp", delete=False) as out:
            probe = Path(out.name)
            out.write(b"RansomGuard audit setup check\n")
        target = normalize_path(str(probe))
        for _ in range(8):
            if any(record["pid"] == os.getpid() and record["target"] == target
                   for record in read_audit_records(folder, 10)):
                return True
            time.sleep(0.25)
        return False
    finally:
        if probe is not None:
            probe.unlink(missing_ok=True)
