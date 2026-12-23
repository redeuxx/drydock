"""Security scans: Trivy and Grype on the images the hosts' containers use.

Each pass first brings both vulnerability databases up to date (trivy --download-db-only,
grype db update), then scans every image that is due against that copy, with the scanners'
own updates off so the whole pass uses one database. An image is due when it was never
scanned, or last scanned security_scan_hours ago (the settings page; never by itself when
0); a scan that old brings the ones past half of it into the same pass (due_scans). The
security page asks for a pass of one host at once, every image of it due.

An image is exported from its host's daemon (docker save, through the same connection as
everything else) to a directory of its own in the staging directory, scanned by both, and
the directory deleted. Nothing runs on the hosts. An image ID scanned on another host in the
same pass is not exported again: its findings are copied. Findings are merged by
vulnerability, package and version; each says which scanner found it. With no database at
all (never downloaded, no internet access), nothing is exported.

Rows live in image_scans, one per host and image ID that a container uses; a row goes when
no container uses its image any more. Errors stored there are safe to show; the scanners'
own output is only logged.

One image at a time, in one thread: a host with many large images takes a while.
Scan in parallel if a pass ever outlasts its interval.
"""

import asyncio
import contextlib
import errno
import json
import logging
import math
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import anyio
import anyio.to_thread
from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from drydock import audit
from drydock.hosts import client
from drydock.hosts.helper import is_helper
from drydock.hosts.inventory import PROJECT_LABEL
from drydock.hosts.manager import HostManager, HostUnavailable
from drydock.models import Host, ImageScan, Installation, utcnow

if TYPE_CHECKING:
    from drydock.notify import Notifier

log = logging.getLogger("drydock.scans")

TRIVY = "/opt/trivy/trivy"
GRYPE = "/opt/grype/grype"
SEVERITIES = ("critical", "high", "medium", "low", "unknown")  # worst first
FIRST_PASS = 600  # seconds after start: not in the way of startup recovery
LOOP_EVERY = 300
EXPORT_TIMEOUT = 600  # seconds the daemon may take to send the next part of an image
DB_TIMEOUT = 15 * 60
SCAN_TIMEOUT = 30 * 60
SPARE_BYTES = 1 << 30  # left free on the staging disk during a scan
DB_ROOM = 9 << 30  # free space a database update needs: a new copy of each beside the old
MAX_FINDINGS = 5000  # per image; the worst are kept
CHUNK = 1 << 20
MAX_REPORT = 64 << 20  # bytes of one scanner's JSON report read (real ones are a few MB)
EXPORT_SLACK = 256 << 20  # an export may exceed the size Docker gave by this much
RETRY_AFTER = timedelta(hours=1)  # a failed scan is tried again after this, not a whole interval
CLOSE_WAIT = 5.0  # seconds a pass under way gets to stop when drydock does
MANUAL_EVERY = 15 * 60  # seconds: the least time between two asked scans of a host or image
SCANNERS = frozenset({"trivy", "grype"})
ALERT_SEVERITIES = ("critical", "high")  # new findings of these are told
ALERT_IMAGES = 10  # images an alert names; the rest are counted
GO_MEMORY = "1536MiB"  # GOMEMLIMIT: the scanners collect garbage harder near it
IMAGE_ID_RE = re.compile(r"sha256:[0-9a-f]{64}")
PROXY_VARIABLES = {"http_proxy", "https_proxy", "no_proxy", "all_proxy"}
FIELD_LIMITS = {"id": 64, "package": 200, "installed": 100, "fixed": 200, "title": 300}


class ScanError(Exception):
    """Safe to show."""


class Stopped(Exception):
    """The scanner closed during a pass."""


# FINDINGS


def severity(value: object) -> str:
    word = str(value or "").lower()
    if word == "negligible":
        return "low"
    return word if word in SEVERITIES else "unknown"


def text(value: object, field: str) -> str:
    return str(value or "")[: FIELD_LIMITS[field]] if isinstance(value, str | int) else ""


def finding(
    vuln_id: object,
    package: object,
    installed: object,
    fixed: object,
    level: object,
    title: object,
    scanner: str,
) -> dict[str, Any]:
    return {
        "id": text(vuln_id, "id"),
        "package": text(package, "package"),
        "installed": text(installed, "installed"),
        "fixed": text(fixed, "fixed"),
        "severity": severity(level),
        "title": text(title, "title"),
        "scanners": [scanner],
    }


def trivy_findings(doc: object) -> list[dict[str, Any]]:
    """From trivy image --format json."""
    found = []
    results = doc.get("Results") if isinstance(doc, dict) else None
    for result in results if isinstance(results, list) else []:
        vulns = result.get("Vulnerabilities") if isinstance(result, dict) else None
        for v in vulns if isinstance(vulns, list) else []:
            if isinstance(v, dict) and v.get("VulnerabilityID"):
                found.append(
                    finding(
                        v.get("VulnerabilityID"),
                        v.get("PkgName"),
                        v.get("InstalledVersion"),
                        v.get("FixedVersion"),
                        v.get("Severity"),
                        v.get("Title"),
                        "trivy",
                    )
                )
    return found


def grype_findings(doc: object) -> list[dict[str, Any]]:
    """From grype -o json. A match under a GitHub advisory ID is filed under its CVE when
    it names one, as Trivy files it."""
    found = []
    matches = doc.get("matches") if isinstance(doc, dict) else None
    for m in matches if isinstance(matches, list) else []:
        if not isinstance(m, dict):
            continue
        vuln = m.get("vulnerability") if isinstance(m.get("vulnerability"), dict) else {}
        artifact = m.get("artifact") if isinstance(m.get("artifact"), dict) else {}
        vuln_id = str(vuln.get("id") or "")
        if not vuln_id:
            continue
        if not vuln_id.startswith("CVE-"):
            related = m.get("relatedVulnerabilities")
            cves = [
                str(r.get("id"))
                for r in (related if isinstance(related, list) else [])
                if isinstance(r, dict) and str(r.get("id") or "").startswith("CVE-")
            ]
            vuln_id = cves[0] if cves else vuln_id
        fix = vuln.get("fix") if isinstance(vuln.get("fix"), dict) else {}
        versions = fix.get("versions") if isinstance(fix.get("versions"), list) else []
        found.append(
            finding(
                vuln_id,
                artifact.get("name"),
                artifact.get("version"),
                ", ".join(str(v) for v in versions if isinstance(v, str)),
                vuln.get("severity"),
                vuln.get("description"),
                "grype",
            )
        )
    return found


def merge(*lists: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """One finding per vulnerability, package and version, the worse severity of the
    scanners that found it; worst first, at most MAX_FINDINGS."""
    merged: dict[tuple[str, str, str], dict[str, Any]] = {}
    for found in lists:
        for f in found:
            key = (f["id"], f["package"], f["installed"])
            seen = merged.get(key)
            if seen is None:
                merged[key] = dict(f, scanners=list(f["scanners"]))
                continue
            for scanner in f["scanners"]:
                if scanner not in seen["scanners"]:
                    seen["scanners"].append(scanner)
            if SEVERITIES.index(f["severity"]) < SEVERITIES.index(seen["severity"]):
                seen["severity"] = f["severity"]
            seen["fixed"] = seen["fixed"] or f["fixed"]
            seen["title"] = seen["title"] or f["title"]
    ordered = sorted(
        merged.values(),
        key=lambda f: (SEVERITIES.index(f["severity"]), not f["fixed"], f["id"], f["package"]),
    )
    return ordered[:MAX_FINDINGS]


def counts(findings: Iterable[dict[str, Any]]) -> dict[str, int]:
    """Findings per severity, every severity named."""
    found = dict.fromkeys(SEVERITIES, 0)
    for f in findings:
        found[f.get("severity", "unknown") if f.get("severity") in found else "unknown"] += 1
    return found


def loads(value: str | None) -> list[Any]:
    try:
        found = json.loads(value or "[]")
    except ValueError:
        return []
    return found if isinstance(found, list) else []


# RUNNING THE SCANNERS


def run_tool(
    args: list[str],
    env: dict[str, str],
    timeout: float,
    stop: threading.Event,
    out: Path | None = None,
) -> tuple[int, bytes, bytes]:
    """Blocking. (exit code, stdout, stderr); with out, stdout goes to that file instead
    (b"" returned). Killed when stop is set or on timeout."""
    with contextlib.ExitStack() as stack:
        sink = stack.enter_context(out.open("wb")) if out is not None else subprocess.PIPE
        proc = stack.enter_context(
            subprocess.Popen(  # noqa: S603 (fixed binaries; never parsed by a shell)
                args, stdin=subprocess.DEVNULL, stdout=sink, stderr=subprocess.PIPE, env=env
            )
        )
        deadline = time.monotonic() + timeout
        while True:
            try:
                stdout, err = proc.communicate(timeout=1)
                return proc.returncode, stdout or b"", err
            except subprocess.TimeoutExpired:
                if stop.is_set() or time.monotonic() > deadline:
                    proc.kill()
                    proc.communicate()
                    if stop.is_set():
                        raise Stopped from None
                    raise ScanError(f"{Path(args[0]).name} took too long.") from None


@dataclass(frozen=True)
class Tools:
    """Where the scanners are and keep their databases."""

    trivy: str
    grype: str
    cache: Path  # trivy/ and grype/ under it
    work: Path  # a directory per scan under it, removed after the scan

    def env(self, tmp: Path | None = None) -> dict[str, str]:
        """The scanners' environment: none of drydock's own, but a proxy when set."""
        proxies = {k: v for k, v in os.environ.items() if k.lower() in PROXY_VARIABLES}
        return proxies | {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.cache),
            "TMPDIR": str(tmp or self.work),
            "XDG_CACHE_HOME": str(self.cache),
            "GRYPE_DB_CACHE_DIR": str(self.cache / "grype"),
            "GRYPE_DB_AUTO_UPDATE": "false",
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            "GOMEMLIMIT": GO_MEMORY,
        }

    def trivy_args(self, *args: str) -> list[str]:
        return [
            self.trivy,
            *args,
            "--cache-dir",
            str(self.cache / "trivy"),
            "--quiet",
            "--skip-version-check",
            "--disable-telemetry",
        ]


def update_databases(tools: Tools, stop: threading.Event) -> list[str]:
    """Blocking. Brings the databases up to date (Trivy's Java one too, for images with
    JARs); the errors, safe to show. Skipped while the cache's disk is short of room, so an
    update never fills the data volume."""
    tools.cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    if shutil.disk_usage(tools.cache).free < DB_ROOM:
        log.warning("Too little free space to update the scanner databases")
        return [
            f"Too little free disk space to update the databases ({DB_ROOM >> 30} GiB needed);"
            " scans use the copy there is."
        ]
    tools.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="db-", dir=tools.work))
    try:
        return update_with(tools, tmp, stop)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def update_with(tools: Tools, tmp: Path, stop: threading.Event) -> list[str]:
    errors = []
    for name, args in (
        ("Trivy", tools.trivy_args("image", "--download-db-only", "--no-progress")),
        ("Trivy Java", tools.trivy_args("image", "--download-java-db-only", "--no-progress")),
        ("Grype", [tools.grype, "db", "update", "-q"]),
    ):
        try:
            code, _, err = run_tool(args, tools.env(tmp), DB_TIMEOUT, stop)
        except ScanError as exc:
            errors.append(f"Updating the {name} database: {exc}")
            continue
        except OSError as exc:
            log.warning("%s database update could not start: %s", name, exc)
            errors.append(f"{name.split()[0]} is not installed.")
            continue
        if code != 0:
            log.warning("%s database update failed (%d): %s", name, code, err[-2000:])
            errors.append(f"Updating the {name} database failed; scans use the copy there is.")
    return errors


def aware(text: str) -> datetime:
    """An ISO time, with at most microseconds, as UTC when it names no zone."""
    text = re.sub(r"(\.\d{6})\d+", r"\1", text.strip()).replace("Z", "+00:00")
    found = datetime.fromisoformat(text)
    return found if found.tzinfo is not None else found.replace(tzinfo=UTC)


def database_dates(tools: Tools, stop: threading.Event) -> dict[str, datetime | None]:
    """Blocking. When each database was built, as far as its files tell; None: there is
    none."""
    dates: dict[str, datetime | None] = {"Trivy": None, "Grype": None}
    try:
        meta = json.loads((tools.cache / "trivy" / "db" / "metadata.json").read_text())
        dates["Trivy"] = aware(str(meta["UpdatedAt"]))
    except OSError, ValueError, KeyError, TypeError:
        pass
    try:
        code, out, _ = run_tool([tools.grype, "db", "status", "-o", "json"], tools.env(), 60, stop)
        if code == 0:
            dates["Grype"] = aware(str(json.loads(out).get("built") or ""))
    except OSError, ScanError, ValueError, AttributeError:
        pass
    return dates


def scan_file(
    tools: Tools, path: Path, tmp: Path, stop: threading.Event
) -> tuple[list[dict[str, Any]], str | None, frozenset[str]]:
    """Blocking. (merged findings, an error safe to show or None, the scanners that failed)
    for an exported image; tmp is the scan's own directory for the scanners' temporary
    files and reports."""
    found: list[list[dict[str, Any]]] = []
    errors = []
    failed = set()
    for name, args, parse in (
        (
            "Trivy",
            tools.trivy_args(
                "image",
                "--input",
                str(path),
                "--format",
                "json",
                "--scanners",
                "vuln",
                "--skip-db-update",
                "--skip-java-db-update",
                "--cache-backend",
                "memory",
                "--timeout",
                f"{SCAN_TIMEOUT}s",
            ),
            trivy_findings,
        ),
        ("Grype", [tools.grype, f"docker-archive:{path}", "-o", "json", "-q"], grype_findings),
    ):
        report = tmp / f"{name.lower()}.json"
        try:
            code, _, err = run_tool(args, tools.env(tmp), SCAN_TIMEOUT, stop, out=report)
        except ScanError as exc:
            errors.append(str(exc))
            failed.add(name.lower())
            continue
        except OSError as exc:
            log.warning("%s could not start: %s", name, exc)
            errors.append(f"{name} is not installed.")
            failed.add(name.lower())
            continue
        if code != 0:
            log.warning("%s failed on %s (%d): %s", name, path.name, code, err[-2000:])
            errors.append(f"{name} failed (exit {code}).")
            failed.add(name.lower())
            continue
        if report.stat().st_size > MAX_REPORT:
            errors.append(f"{name}'s report was too large to read.")
            failed.add(name.lower())
            continue
        try:
            found.append(parse(json.loads(report.read_bytes())))
        except ValueError:
            errors.append(f"{name}'s report was not understood.")
            failed.add(name.lower())
    return merge(*found), " ".join(errors) or None, frozenset(failed)


def export(api: Any, image_id: str, size: int, tmp: Path, stop: threading.Event) -> Path:
    """Blocking. Saves the image (docker save) to image.tar in tmp. Room is needed for the
    file and again for the layers the scanners unpack beside it; an export that grows past
    the size Docker gave is cut off rather than allowed to fill the disk."""
    if shutil.disk_usage(tmp).free < 2 * size + SPARE_BYTES:
        raise ScanError("Not enough free disk space to export the image for scanning.")
    path = tmp / "image.tar"
    written = 0
    try:
        with path.open("xb") as out:
            for chunk in api.get_image(image_id, chunk_size=CHUNK):
                if stop.is_set():
                    raise Stopped
                written += len(chunk)
                if written > size + EXPORT_SLACK:
                    raise ScanError("The image export was larger than Docker said it is.")
                out.write(chunk)
    except OSError as exc:
        if exc.errno in (errno.ENOSPC, errno.EDQUOT):
            raise ScanError("The disk filled up while exporting the image for scanning.") from exc
        raise
    return path


def in_use(containers: list[dict[str, Any]], instance_id: str) -> dict[str, dict[str, Any]]:
    """Image ID to {"image": the reference, "containers": [{"name", "project"}]} for the
    images the containers use, this installation's helpers left out."""
    images: dict[str, dict[str, Any]] = {}
    for c in containers:
        labels = c.get("Labels") or {}
        image_id = str(c.get("ImageID") or "")
        if is_helper(labels, instance_id) or not IMAGE_ID_RE.fullmatch(image_id):
            continue
        names = c.get("Names") or [str(c.get("Id", ""))[:12]]
        entry = images.setdefault(image_id, {"image": str(c.get("Image") or ""), "containers": []})
        entry["containers"].append(
            {"name": str(names[0]).lstrip("/"), "project": labels.get(PROJECT_LABEL)}
        )
    for entry in images.values():
        entry["containers"].sort(key=lambda c: (c["project"] or "", c["name"]))
        if entry["image"].startswith("sha256:"):  # its tag moved: no name to show
            entry["image"] = entry["image"][7:19]
    return images


def summary(findings: list[dict[str, Any]]) -> dict[str, int]:
    """What the list shows: findings per severity and how many have a fixed version."""
    return counts(findings) | {"fixable": sum(1 for f in findings if f.get("fixed"))}


def due_scans(
    rows: list[tuple[Host, ImageScan]],
    asked: set[tuple[int, int | None]],
    every: timedelta | None,
    now: datetime,
) -> list[tuple[Host, ImageScan]]:
    """The images a pass scans: those asked for and, with an interval, those never scanned,
    last scanned that long ago, or failed RETRY_AFTER ago. Once one has reached the interval,
    every image past half of it goes along. Images finish minutes apart, so they would
    otherwise come due in ever more passes, each with its own database update, and an image
    two hosts share would be exported from both. Half, because of two groups scanned at
    different times of the day one is then always old enough to join the other."""
    ages = {id(r): now - r.scanned_at for _, r in rows if r.scanned_at is not None}
    if every is not None and any(age >= every for age in ages.values()):
        every /= 2
    return [
        (host, row)
        for host, row in rows
        if (host.id, None) in asked
        or (host.id, row.id) in asked
        or (
            every is not None  # else only what was asked for
            and (
                row.scanned_at is None
                or ages[id(row)] >= every
                or (row.error is not None and ages[id(row)] >= RETRY_AFTER)
            )
        )
    ]


# THE SCANNER


@dataclass(frozen=True)
class Progress:
    host: str
    image: str
    index: int  # 1-based
    total: int


class Scanner:
    def __init__(
        self,
        sessions: sessionmaker[Session],
        hosts: HostManager,
        tools: Tools,
        notifier: Notifier | None = None,
    ) -> None:
        self._sessions = sessions
        self._hosts = hosts
        self._tools = tools
        self._notifier = notifier
        self._stop = threading.Event()
        self._wake = asyncio.Event()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._limiter = anyio.CapacityLimiter(1)  # its own thread, not the routes'
        # What the page asked to scan now: (host, None) for all its images, (host, scan id)
        # for one; and when each was last asked, monotonic, for MANUAL_EVERY.
        self._asked: set[tuple[int, int | None]] = set()
        self._asked_at: dict[tuple[int, int | None], float] = {}
        self._asking = threading.Lock()  # the routes ask from their thread pool
        self._idle = threading.Event()  # no pass thread is running
        self._idle.set()
        self._task: asyncio.Task[None] | None = None
        self.progress: Progress | None = None
        self.running = False  # a pass is under way
        self.updating = False  # its database update is
        self.db_errors: list[str] = []  # from the last pass's database update
        self.db_dates: dict[str, datetime | None] = {}

    def start(self) -> None:
        """Only in the process holding the data directory lock. What a crash mid-scan
        left in the work directory goes."""
        shutil.rmtree(self._tools.work, ignore_errors=True)
        self._loop = asyncio.get_running_loop()
        self._task = asyncio.create_task(self._run(), name="security-scanner")

    async def close(self) -> None:
        """Stops the scanner, and gives a pass under way CLOSE_WAIT to stop (the scanners
        are checked every second) and tell what it found while the notifier still takes
        it."""
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
        await anyio.to_thread.run_sync(self._idle.wait, CLOSE_WAIT)

    def scan_now(self, host_id: int, scan_id: int | None = None) -> int:
        """Asks for a pass that scans every image of the host, or the one image scan_id
        names, however recently it was scanned; safe from any thread. 0: asked; -1: asked
        already; else the seconds until it may be asked again (MANUAL_EVERY)."""
        key = (host_id, scan_id)
        with self._asking:
            if key in self._asked or (host_id, None) in self._asked:
                return -1
            now = time.monotonic()
            last = self._asked_at.get(key)
            if last is not None and now - last < MANUAL_EVERY:
                return math.ceil(last + MANUAL_EVERY - now)
            for old in [k for k, at in self._asked_at.items() if now - at >= MANUAL_EVERY]:
                del self._asked_at[old]
            self._asked_at[key] = now
            self._asked.add(key)
        if self._loop is not None and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._wake.set)
        return 0

    def asked(self, host_id: int, scan_id: int | None = None) -> bool:
        return (host_id, scan_id) in self._asked

    async def _run(self) -> None:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._wake.wait(), FIRST_PASS)
        while True:
            self._wake.clear()
            asked = set(self._asked)
            try:
                await anyio.to_thread.run_sync(
                    self._idle_after, asked, limiter=self._limiter, abandon_on_cancel=True
                )
            except Exception:
                log.exception("The security scan failed")
            finally:
                self._asked -= asked
                self.progress = None
                self.running = False
            if self._stop.is_set():
                return
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), LOOP_EVERY)

    def _idle_after(self, asked: set[tuple[int, int | None]]) -> None:
        self._idle.clear()
        try:
            self._pass(asked)
        finally:
            self._idle.set()

    def _pass(self, asked: set[tuple[int, int | None]]) -> None:
        """Blocking. Reads which images each host uses, then scans the due ones."""
        with self._sessions() as db:
            hours = db.scalar(select(Installation.security_scan_hours)) or 0
            hosts = list(db.scalars(select(Host).where(Host.enabled).order_by(Host.name)))
            for h in hosts:
                db.expunge(h)
        every = timedelta(hours=hours) if hours else None
        asked_hosts = {host_id for host_id, _ in asked}
        hosts = [h for h in hosts if h.id in asked_hosts or every is not None]
        if not hosts:
            return
        self.running = True
        began = utcnow()
        read: list[tuple[Host, ImageScan]] = []
        urls: dict[int, str] = {}
        for host in hosts:
            try:
                urls[host.id] = self._hosts.docker_url(host)
                with client.open_client(urls[host.id]) as handle:
                    images = in_use(handle.client.api.containers(all=True), self._hosts.instance_id)
                rows = self._record(host.id, images)
            except Exception as exc:  # unreachable, or deleted meanwhile: the next pass
                level = logging.INFO if isinstance(exc, HostUnavailable) else logging.WARNING
                log.log(
                    level, "Host %s: reading its containers for scanning failed: %s", host.id, exc
                )
                continue
            read += [(host, row) for row in rows]
        due = due_scans(read, asked, every, began)
        if not due:
            return
        self.updating = True
        try:
            self.db_errors = update_databases(self._tools, self._stop)
            self.db_dates = database_dates(self._tools, self._stop)
        finally:
            self.updating = False
        if not any(self.db_dates.values()):
            for _, row in due:
                self._store(row.id, [], "No vulnerability database could be downloaded yet.")
            return
        found: dict[int, tuple[Host, list[tuple[str, dict[str, int]]]]] = {}
        try:
            for index, (host, row) in enumerate(due, 1):
                if self._stop.is_set():
                    raise Stopped
                with self._sessions() as db:
                    if not db.scalar(select(Host.enabled).where(Host.id == host.id)):
                        continue  # disabled or deleted during the pass: no connecting to it
                self.progress = Progress(host.name, row.image, index, len(due))
                findings, error, failed = self._scan(urls[host.id], row, began)
                if new := self._store(row.id, findings, error, failed):
                    image = row.image or row.image_id[7:19]
                    found.setdefault(host.id, (host, []))[1].append((image, new))
        finally:  # what was found before a stop is still told: close() waits for it, and
            # main.py closes the scanner before the notifier
            for host, images in found.values():
                try:
                    self._tell(host, images)
                except Exception:
                    log.exception("Host %s: telling about new vulnerabilities failed", host.id)

    def _tell(self, host: Host, images: list[tuple[str, dict[str, int]]]) -> None:
        """Blocking. New critical and high findings in a host's images: an audit event (the
        bell shows it to admins) and the notification target the settings name, if any."""

        def told(numbers: dict[str, int]) -> str:
            return ", ".join(f"{numbers[s]} {s}" for s in ALERT_SEVERITIES if numbers.get(s))

        total = {s: sum(n.get(s, 0) for _, n in images) for s in ALERT_SEVERITIES}
        found = "vulnerability" if sum(total.values()) == 1 else "vulnerabilities"
        plural = "" if len(images) == 1 else "s"
        text = f"{host.name}: new {told(total)} {found} in {len(images)} image{plural}."
        lines = [f"{image[:100]}: {told(n)}" for image, n in images[:ALERT_IMAGES]]
        if len(images) > ALERT_IMAGES:
            lines.append(f"and {len(images) - ALERT_IMAGES} more")
        with self._sessions() as db, db.begin():
            audit.record(
                db,
                actor=None,
                action="alert.vulnerable",
                target=f"host:{host.id}",
                outcome="failure",
                details={"host": host.name, "text": text, "images": len(images)},
            )
            target_id = db.scalar(select(Installation.security_target_id))
        if target_id is not None and self._notifier is not None:
            body = "\n".join([text, *lines])
            self._notifier.alert(
                target_id, f"drydock: {text}", body, True, path=f"/security?host={host.id}"
            )

    def _store(
        self,
        row_id: int,
        findings: list[dict[str, Any]],
        error: str | None,
        failed: frozenset[str] = SCANNERS,
    ) -> dict[str, int]:
        """Stores a scan's outcome; how many of its findings of each ALERT_SEVERITIES the
        image's stored findings did not have at that severity (all of them on its first
        scan). When scanners failed, the stored findings they had found are merged
        with what the others found, so what is stored never shrinks nor softens by a failure
        and nothing is told twice when the scanner works again."""
        new: dict[str, int] = {}
        with self._sessions() as db, db.begin():
            current = db.get(ImageScan, row_id)
            if current is None:  # gone with its host meanwhile
                return new
            stored = [f for f in loads(current.findings) if isinstance(f, dict)]
            before = {(f.get("id"), f.get("package")): f.get("severity") for f in stored}
            for f in findings:
                level = f.get("severity")
                if level in ALERT_SEVERITIES and (
                    before.get((f.get("id"), f.get("package"))) not in ALERT_SEVERITIES
                ):
                    new[level] = new.get(level, 0) + 1
            if error is not None:  # merge keeps the worse severity of the two copies
                findings = merge(
                    findings,
                    [
                        f
                        for f in stored
                        if isinstance(f.get("scanners"), list)
                        and set(f["scanners"]) & failed
                        and all(isinstance(f.get(k), str) for k in ("id", "package", "installed"))
                        and "fixed" in f
                        and "title" in f
                        and f.get("severity") in SEVERITIES
                    ],
                )
            current.findings = json.dumps(findings)
            current.summary = json.dumps(summary(findings))
            current.error = error
            current.scanned_at = utcnow()
        return new

    def _record(self, host_id: int, images: dict[str, dict[str, Any]]) -> list[ImageScan]:
        """Stores which images the host's containers use; its rows, detached. A new image
        ID of a reference scanned before (an updated image) starts from that scan's
        findings, unshown until it is scanned itself, so only what the update brought in
        is told as new. An image whose tag has moved on keeps the reference it had, so that
        the update still finds it."""
        with self._sessions() as db, db.begin():
            rows = {
                r.image_id: r
                for r in db.scalars(select(ImageScan).where(ImageScan.host_id == host_id))
            }
            # Only the predecessors' findings are read: each can be large.
            names = {e["image"][:500] for i, e in images.items() if i not in rows}
            last = dict(
                db.execute(
                    select(ImageScan.image, ImageScan.findings)
                    .where(
                        ImageScan.host_id == host_id,
                        ImageScan.scanned_at.is_not(None),
                        ImageScan.image.in_(names),
                    )
                    .order_by(ImageScan.scanned_at)  # of two, the last scanned counts
                ).all()
                if names
                else []
            )
            db.execute(
                delete(ImageScan).where(
                    ImageScan.host_id == host_id, ImageScan.image_id.not_in(list(images))
                )
            )
            kept = []
            for image_id, entry in images.items():
                row = rows.get(image_id)
                if row is None:
                    row = ImageScan(host_id=host_id, image_id=image_id)
                    row.findings = last.get(entry["image"][:500], "[]")
                    db.add(row)
                if not row.image or entry["image"] != image_id[7:19]:
                    row.image = entry["image"][:500]
                row.containers = json.dumps(entry["containers"])
                kept.append(row)
            db.flush()
            for row in kept:
                db.expunge(row)
        return kept

    def _scan(
        self, url: str, row: ImageScan, began: datetime
    ) -> tuple[list[dict[str, Any]], str | None, frozenset[str]]:
        """Blocking. The image's findings, error and failed scanners: copied when another
        host's copy of it was scanned in this pass, else exported and scanned. Only this
        pass's, so every copy of an image is due at the same time and one of them is always
        scanned anew."""
        with self._sessions() as db:
            twin = db.scalar(
                select(ImageScan.findings)
                .where(
                    ImageScan.image_id == row.image_id,
                    ImageScan.id != row.id,
                    ImageScan.error.is_(None),
                    ImageScan.scanned_at >= began,
                )
                .limit(1)
            )
            if twin is not None:
                return loads(twin), None, frozenset()
        self._tools.work.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="scan-", dir=self._tools.work))
        try:
            with client.open_client(url, EXPORT_TIMEOUT) as handle:
                api = handle.client.api
                size = int(api.inspect_image(row.image_id).get("Size") or 0)
                path = export(api, row.image_id, size, tmp, self._stop)
            return scan_file(self._tools, path, tmp, self._stop)
        except Stopped, KeyboardInterrupt:
            raise
        except ScanError as exc:
            return [], str(exc), SCANNERS
        except Exception as exc:
            if self._stop.is_set():  # the connection closed under a shutdown: not a failure
                raise Stopped from exc
            log.warning("Exporting %s for scanning failed: %s", row.image_id[:19], exc)
            return [], "The image could not be read from its host.", SCANNERS
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
