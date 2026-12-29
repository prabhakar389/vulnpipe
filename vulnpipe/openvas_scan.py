"""OpenVAS / Greenbone (GVM): drive a scan over GMP, then parse the XML report.

The scan itself needs a running gvmd. See README for a Docker-based setup.
Everything created in GVM (target, task) is deleted in a `finally` block, so
a failed or interrupted run never leaves orphaned tasks scanning your network.
"""

from __future__ import annotations

import ipaddress
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Union

from .cvss import base_score
from .models import Finding, clamp_score, slugify
from .safety import AuditLog, ParseError, ScanError, safe_xml_fromstring, sanitize_text

# Built-in IDs that ship with every Greenbone Community Edition install.
CONFIG_FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
SCANNER_OPENVAS_DEFAULT = "08b69003-5fc2-4037-a479-93b440211c73"
PORT_LIST_ALL_IANA_TCP = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"
REPORT_FORMAT_XML = "a994b278-1f62-11e1-96ac-406186ea4fc5"

_RUNNING = {"New", "Requested", "Queued", "Running", "Processing"}
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


@dataclass
class GvmSettings:
    socket_path: str = "/run/gvmd/gvmd.sock"
    host: Optional[str] = None  # set to use TLS instead of the unix socket
    port: int = 9390
    username: str = ""
    password: str = field(default="", repr=False)  # repr=False: never print the password
    min_qod: int = 70  # ignore low-confidence detections


def scan_with_openvas(
    targets: Sequence[str],
    settings: GvmSettings,
    *,
    name: str,
    timeout_s: int = 7200,
    poll_s: float = 15.0,
    audit: Optional[AuditLog] = None,
    progress: Optional[Callable[[str], None]] = None,
    sleep: Callable[[float], None] = time.sleep,
) -> bytes:
    """Create target+task, run it, wait, fetch the XML report, always clean up."""
    try:
        from gvm.connections import TLSConnection, UnixSocketConnection
        from gvm.protocols.gmp import Gmp
        from gvm.transforms import EtreeCheckCommandTransform
    except ImportError as exc:
        raise ScanError("python-gvm is not installed. Run: pip install python-gvm") from exc

    if not settings.username or not settings.password:
        raise ScanError("GVM credentials missing: set GVM_USERNAME and GVM_PASSWORD.")
    note = progress or (lambda _msg: None)
    try:
        connection = (
            TLSConnection(hostname=settings.host, port=settings.port)
            if settings.host
            else UnixSocketConnection(path=settings.socket_path)
        )
        gmp_ctx = Gmp(connection, transform=EtreeCheckCommandTransform())
    except Exception as exc:  # library raises several types
        raise ScanError(f"Could not connect to GVM: {sanitize_text(exc, 200)}") from exc

    target_id = task_id = None
    try:
        with gmp_ctx as gmp:
            try:
                gmp.authenticate(settings.username, settings.password)
            except Exception as exc:
                raise ScanError(f"GVM login failed: {sanitize_text(exc, 200)}") from exc

            stamp = time.strftime("%Y%m%d-%H%M%S")
            target_id = _new_id(gmp.create_target(
                name=f"{name}-target-{stamp}", hosts=list(targets), port_list_id=PORT_LIST_ALL_IANA_TCP))
            task_id = _new_id(gmp.create_task(
                name=f"{name}-task-{stamp}", config_id=CONFIG_FULL_AND_FAST,
                target_id=target_id, scanner_id=SCANNER_OPENVAS_DEFAULT))
            if audit:
                audit.record("openvas_start", targets=list(targets), task_id=task_id)
            start = gmp.start_task(task_id)
            started_report = (start.findtext("report_id") if start is not None else None) or ""

            deadline = time.monotonic() + timeout_s
            report_id = ""
            while True:
                task = gmp.get_task(task_id).find("task")
                status = (task.findtext("status") or "").strip() if task is not None else ""
                pct = (task.findtext("progress") or "?").strip() if task is not None else "?"
                note(f"OpenVAS: {status or 'unknown'} ({pct}%)")
                if status == "Done":
                    ref = task.find("last_report/report")
                    report_id = (ref.get("id") if ref is not None else "") or started_report
                    break
                if status not in _RUNNING:
                    raise ScanError(f"OpenVAS task ended with status '{status or 'unknown'}'.")
                if time.monotonic() > deadline:
                    raise ScanError(f"OpenVAS scan did not finish within {timeout_s} seconds.")
                sleep(poll_s)

            if not report_id:
                raise ScanError("OpenVAS finished but returned no report id.")
            report = gmp.get_report(
                report_id,
                report_format_id=REPORT_FORMAT_XML,
                ignore_pagination=True,
                details=True,
                filter_string=f"apply_overrides=1 min_qod={int(settings.min_qod)} rows=-1",
            )
            data = ET.tostring(report, encoding="utf-8")
            if audit:
                audit.record("openvas_done", report_id=report_id, bytes=len(data))
            return data
    finally:
        _cleanup(gmp_ctx, settings, task_id, target_id, audit)


def _new_id(response) -> str:
    value = response.get("id") if response is not None else None
    if not value:
        raise ScanError("GVM did not return an id for the object it created.")
    return value


def _cleanup(gmp_ctx, settings: GvmSettings, task_id, target_id, audit) -> None:
    """Best-effort removal of the task and target; never masks the original error."""
    if not (task_id or target_id):
        return
    try:
        with gmp_ctx as gmp:
            gmp.authenticate(settings.username, settings.password)
            if task_id:
                try:
                    gmp.stop_task(task_id)
                except Exception:
                    pass  # already finished/stopped
                gmp.delete_task(task_id, ultimate=True)
            if target_id:
                gmp.delete_target(target_id, ultimate=True)
        if audit:
            audit.record("openvas_cleanup", task_id=task_id, target_id=target_id)
    except Exception as exc:
        if audit:
            audit.record("openvas_cleanup_failed", error=sanitize_text(exc, 200))


# --------------------------------------------------------------------------- parsing


@dataclass
class OpenVASResult:
    findings: List[Finding] = field(default_factory=list)
    hostnames: Dict[str, str] = field(default_factory=dict)
    skipped_info: int = 0
    skipped_invalid: int = 0
    scan_start: str = ""
    scan_end: str = ""


def _tags(text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in (text or "").split("|"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_openvas_xml(source: Union[bytes, str], *, include_info: bool = False) -> OpenVASResult:
    root = safe_xml_fromstring(source)
    if "report" not in root.tag and root.find(".//report") is None and root.find(".//result") is None:
        raise ParseError("This does not look like a GVM/OpenVAS XML report.")
    res = OpenVASResult(
        scan_start=sanitize_text(root.findtext(".//scan_start") or "", 40),
        scan_end=sanitize_text(root.findtext(".//scan_end") or "", 40),
    )
    for r in root.iter("result"):
        host_el = r.find("host")
        raw_ip = (host_el.text or "").strip() if host_el is not None else ""
        try:
            ip = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            res.skipped_invalid += 1
            continue
        hostname = sanitize_text(host_el.findtext("hostname") or "", 120)
        if hostname:
            res.hostnames[ip] = hostname

        nvt = r.find("nvt")
        tags = _tags(nvt.findtext("tags") or "") if nvt is not None else {}
        vector = tags.get("cvss_base_vector", "")
        score = clamp_score(r.findtext("severity"))
        if score == 0.0 and nvt is not None:
            score = clamp_score(nvt.findtext("cvss_base"))
        if score == 0.0 and vector:
            try:
                score = base_score(vector)
            except ValueError:
                pass
        if score == 0.0 and not include_info:
            res.skipped_info += 1
            continue

        title = sanitize_text(r.findtext("name") or (nvt.findtext("name") if nvt is not None else "") or "Unnamed finding", 160)
        port: Optional[int] = None
        proto = "tcp"
        m = re.fullmatch(r"(\d{1,5})/(tcp|udp)", (r.findtext("port") or "").strip())
        if m and 0 < int(m.group(1)) < 65536:
            port, proto = int(m.group(1)), m.group(2)

        oid = (nvt.get("oid") if nvt is not None else "") or ""
        cves: List[str] = []
        if nvt is not None:
            for ref in nvt.findall("refs/ref"):
                cid = (ref.get("id") or "").strip().upper()
                if ref.get("type", "").lower() == "cve" and _CVE_RE.match(cid):
                    cves.append(cid)
        try:
            qod = int((r.findtext("qod/value") or "100").strip())
        except ValueError:
            qod = 100
        solution = (nvt.findtext("solution") if nvt is not None else "") or tags.get("solution", "")
        summary = (tags.get("summary") or "").strip()
        raw_desc = (r.findtext("description") or "").strip()
        if summary and raw_desc and raw_desc != summary:
            desc = f"{summary}\n{raw_desc}"
        else:
            desc = raw_desc or summary

        res.findings.append(
            Finding(
                source="openvas", host=ip, port=port, proto=proto, title=title, cvss=score,
                key=f"ov-{oid}" if re.fullmatch(r"[0-9.]{5,80}", oid) else slugify(title),
                description=sanitize_text(desc, 1500),
                solution=sanitize_text(solution, 800),
                vector=sanitize_text(vector, 100),
                cves=sorted(set(cves))[:15],
                confidence=max(0, min(100, qod)),
            )
        )
    return res
