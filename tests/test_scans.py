"""Security scans (drydock/scans.py) and the security page (routes/security_scans.py)."""

import errno
import json
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy.orm import undefer

from drydock import scans
from drydock.hosts.helper import helper_labels
from drydock.models import ImageScan
from drydock.scans import (
    ScanError,
    Scanner,
    Stopped,
    Tools,
    counts,
    grype_findings,
    in_use,
    merge,
    run_tool,
    trivy_findings,
)
from drydock.templating import advisory
from tests.conftest import Browser, add_user
from tests.test_jobs import add_host

pytestmark = pytest.mark.anyio

IMAGE_A = "sha256:" + "a" * 64
IMAGE_B = "sha256:" + "b" * 64

TRIVY_REPORT = {
    "Results": [
        {
            "Target": "x (alpine 3.18.0)",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-6119",
                    "PkgName": "libcrypto3",
                    "InstalledVersion": "3.1.0-r4",
                    "FixedVersion": "3.1.7-r0",
                    "Severity": "MEDIUM",
                    "Title": "openssl: type confusion",
                },
                {
                    "VulnerabilityID": "CVE-2022-48174",
                    "PkgName": "busybox",
                    "InstalledVersion": "1.36.0-r9",
                    "FixedVersion": "1.36.1-r1",
                    "Severity": "CRITICAL",
                },
                "junk",
            ],
        },
        {"Target": "app", "Vulnerabilities": None},
    ]
}
GRYPE_REPORT = {
    "matches": [
        {
            "vulnerability": {
                "id": "CVE-2024-6119",
                "severity": "High",
                "fix": {"versions": ["3.1.7-r0"], "state": "fixed"},
            },
            "artifact": {"name": "libcrypto3", "version": "3.1.0-r4"},
        },
        {
            "vulnerability": {"id": "GHSA-xxxx-yyyy-zzzz", "severity": "Negligible", "fix": {}},
            "relatedVulnerabilities": [{"id": "CVE-2025-1"}],
            "artifact": {"name": "requests", "version": "2.0.0"},
        },
        {"vulnerability": "junk"},
    ]
}


# FINDINGS


def test_both_reports_merge_into_one_finding_per_vulnerability_and_package() -> None:
    merged = merge(trivy_findings(TRIVY_REPORT), grype_findings(GRYPE_REPORT))
    assert [(f["id"], f["severity"], f["scanners"]) for f in merged] == [
        ("CVE-2022-48174", "critical", ["trivy"]),
        ("CVE-2024-6119", "high", ["trivy", "grype"]),  # the worse of the two
        ("CVE-2025-1", "low", ["grype"]),  # filed under its CVE; negligible is low
    ]
    assert merged[1]["fixed"] == "3.1.7-r0" and merged[1]["title"] == "openssl: type confusion"
    assert counts(merged) == {"critical": 1, "high": 1, "medium": 0, "low": 1, "unknown": 0}


@pytest.mark.parametrize("junk", [None, [], "x", {"Results": "x"}, {"matches": [None, 1]}])
def test_reports_of_the_wrong_shape_find_nothing(junk: Any) -> None:
    assert trivy_findings(junk) == [] and grype_findings(junk) == []


def test_findings_are_capped_worst_first(monkeypatch) -> None:
    monkeypatch.setattr(scans, "MAX_FINDINGS", 2)
    found = [
        scans.finding(f"CVE-{i}", "p", "1", "", level, "", "trivy")
        for i, level in enumerate(["LOW", "CRITICAL", "HIGH", "nonsense"])
    ]
    assert [f["severity"] for f in merge(found)] == ["critical", "high"]
    long = scans.finding("C" * 500, "p" * 500, 1, None, "HIGH", ["x"], "grype")
    assert len(long["id"]) == 64 and len(long["package"]) == 200
    assert long["installed"] == "1" and long["fixed"] == "" and long["title"] == ""


def test_images_in_use_leave_out_helpers_and_name_their_stacks() -> None:
    helper = helper_labels("me")
    found = in_use(
        [
            {
                "Names": ["/web"],
                "ImageID": IMAGE_A,
                "Image": "nginx:1",
                "Labels": {"com.docker.compose.project": "site"},
            },
            {"Names": ["/cron"], "ImageID": IMAGE_A, "Image": "nginx:1", "Labels": None},
            {"Names": ["/old"], "ImageID": IMAGE_B, "Image": IMAGE_B},
            {"Names": ["/helper"], "ImageID": "sha256:" + "c" * 64, "Labels": helper},
            {"Names": ["/odd"], "ImageID": "not-an-id"},
        ],
        "me",
    )
    assert found == {
        IMAGE_A: {
            "image": "nginx:1",
            "containers": [
                {"name": "cron", "project": None},
                {"name": "web", "project": "site"},
            ],
        },
        IMAGE_B: {"image": "b" * 12, "containers": [{"name": "old", "project": None}]},
    }


# RUNNING THE SCANNERS


def test_a_scanner_that_takes_too_long_is_killed() -> None:
    with pytest.raises(ScanError, match="sleep took too long"):
        run_tool(["/bin/sleep", "30"], {}, 1.5, threading.Event())
    stop = threading.Event()
    stop.set()
    with pytest.raises(Stopped):
        run_tool(["/bin/sleep", "30"], {}, 60, stop)


def test_the_scanners_get_no_drydock_environment(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("DRYDOCK_SECRET_KEY", "secret")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy:3128")
    env = Tools("t", "g", tmp_path / "cache", tmp_path / "work").env(tmp_path / "one")
    assert "DRYDOCK_SECRET_KEY" not in env and env["HTTPS_PROXY"] == "http://proxy:3128"
    assert env["TMPDIR"] == str(tmp_path / "one") and env["GRYPE_DB_AUTO_UPDATE"] == "false"


def test_an_export_stopped_midway_leaves_no_file(tmp_path: Path) -> None:
    stop = threading.Event()

    def chunks(*args: Any, **kwargs: Any) -> Any:
        yield b"part"
        stop.set()
        yield b"more"

    with pytest.raises(Stopped):
        scans.export(SimpleNamespace(get_image=chunks), IMAGE_A, 1, tmp_path, stop)
    assert (tmp_path / "image.tar").read_bytes() == b"part", "the caller removes the directory"


def test_an_export_larger_than_docker_said_is_cut_off(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(scans, "EXPORT_SLACK", 4)
    api = SimpleNamespace(get_image=lambda *a, **k: iter([b"12345", b"6789"]))
    with pytest.raises(ScanError, match="larger than Docker said"):
        scans.export(api, IMAGE_A, 1, tmp_path, threading.Event())


def test_a_full_disk_mid_export_is_told_as_such(tmp_path: Path) -> None:
    def full(*args: Any, **kwargs: Any) -> Any:
        yield b"x"
        raise OSError(errno.ENOSPC, "No space left on device")

    with pytest.raises(ScanError, match="disk filled up"):
        scans.export(SimpleNamespace(get_image=full), IMAGE_A, 1, tmp_path, threading.Event())


def test_a_report_past_the_cap_is_not_read(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(scans, "MAX_REPORT", 10)
    tools = fake_tools(tmp_path)
    (tmp_path / "scan").mkdir()
    found, error, failed = scans.scan_file(
        tools, tmp_path / "x.tar", tmp_path / "scan", threading.Event()
    )
    assert (
        found == []
        and error == "Trivy's report was too large to read. Grype's report was too large to read."
        and failed == scans.SCANNERS
    )


async def test_starting_clears_what_a_crash_left(admin: Browser, tmp_path: Path) -> None:
    tools = Tools("t", "g", tmp_path / "cache", tmp_path / "work")
    (tools.work / "scan-x").mkdir(parents=True)
    (tools.work / "scan-x" / "image.tar").write_bytes(b"x")
    scanner = Scanner(admin.app.state.sessionmaker, admin.app.state.hosts, tools)
    scanner.start()
    await scanner.close()
    assert not tools.work.exists()


def test_an_export_needs_room_for_the_image(tmp_path: Path) -> None:
    api = SimpleNamespace(get_image=lambda *a, **k: iter([b"x"]))
    with pytest.raises(ScanError, match="Not enough free disk space"):
        scans.export(api, IMAGE_A, 1 << 60, tmp_path, threading.Event())
    assert list(tmp_path.iterdir()) == []


def fake_tools(tmp_path: Path, trivy_exit: int = 0, databases: bool = True) -> Tools:
    """Scripts that log their arguments and print the reports above; with databases, as
    if both were downloaded."""
    log = tmp_path / "calls.log"
    if databases:
        meta = tmp_path / "cache" / "trivy" / "db" / "metadata.json"
        meta.parent.mkdir(parents=True)
        meta.write_text('{"UpdatedAt": "2026-12-07T13:03:22.937858219Z"}')
    (tmp_path / "trivy.json").write_text(json.dumps(TRIVY_REPORT))
    (tmp_path / "grype.json").write_text(json.dumps(GRYPE_REPORT))
    trivy = tmp_path / "trivy"
    trivy.write_text(
        "#!/bin/sh\n"
        f'echo "trivy $*" >> {log}\n'
        'case "$*" in *download-*) exit 0 ;; esac\n'
        f"[ {trivy_exit} = 0 ] || exit {trivy_exit}\n"
        f"cat {tmp_path / 'trivy.json'}\n"
    )
    grype = tmp_path / "grype"
    built = '{"built": "2026-12-07T06:29:24"}' if databases else ""
    grype.write_text(
        "#!/bin/sh\n"
        f'echo "grype $*" >> {log}\n'
        f"case \"$1 $2\" in 'db status') echo '{built}'; exit 0 ;; esac\n"
        'case "$1" in db) exit 0 ;; esac\n'
        f"cat {tmp_path / 'grype.json'}\n"
    )
    trivy.chmod(0o700)
    grype.chmod(0o700)
    return Tools(str(trivy), str(grype), tmp_path / "cache", tmp_path / "work")


class FakeApi:
    def __init__(self, containers: list[dict[str, Any]]) -> None:
        self._containers = containers
        self.exported: list[str] = []

    def containers(self, all: bool = False) -> list[dict[str, Any]]:
        return self._containers

    def inspect_image(self, image_id: str) -> dict[str, Any]:
        return {"Size": 3}

    def get_image(self, image_id: str, chunk_size: int) -> Any:
        self.exported.append(image_id)
        return iter([b"tar", b"ball"])


class FakeHandle:
    def __init__(self, api: FakeApi) -> None:
        self.client = SimpleNamespace(api=api)

    def __enter__(self) -> FakeHandle:
        return self

    def __exit__(self, *exc: object) -> None:
        pass


def scanner_for(admin: Browser, monkeypatch, tools: Tools, apis: dict[str, FakeApi]) -> Scanner:
    hosts = admin.app.state.hosts
    monkeypatch.setattr(scans, "DB_ROOM", 0)  # whatever the test machine's disk has free
    monkeypatch.setattr(hosts, "docker_url", lambda h: h.name)
    monkeypatch.setattr(
        scans.client, "open_client", lambda url, timeout=None: FakeHandle(apis[url])
    )
    return Scanner(admin.app.state.sessionmaker, hosts, tools)


def stored(admin: Browser) -> dict[tuple[int, str], ImageScan]:
    with admin.app.state.sessionmaker() as db:
        rows = db.query(ImageScan).options(undefer(ImageScan.findings))
        return {(r.host_id, r.image_id): r for r in rows}


async def test_a_pass_updates_the_databases_first_then_scans_each_image_once(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    one, two = add_host(admin, "one"), add_host(admin, "two")
    web = {"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1", "Labels": {}}
    apis = {"one": FakeApi([web]), "two": FakeApi([web, {"Names": ["/db"], "ImageID": IMAGE_B}])}
    tools = fake_tools(tmp_path)
    scanner = scanner_for(admin, monkeypatch, tools, apis)

    scanner._pass(set())  # the default interval: every image is due once
    calls = [c for c in (tmp_path / "calls.log").read_text().splitlines() if "status" not in c]
    assert "--download-db-only" in calls[0] and "--download-java-db-only" in calls[1]
    assert calls[2].startswith("grype db update")
    scan_calls = calls[3:]
    assert all("--skip-java-db-update" in c for c in scan_calls if c.startswith("trivy"))
    assert len(scan_calls) == 4, "two images, both scanners; the twin was copied"
    assert apis["one"].exported + apis["two"].exported in ([IMAGE_A, IMAGE_B], [IMAGE_B, IMAGE_A])
    assert list(tools.work.iterdir()) == [], "each scan's directory is deleted"
    assert scanner.db_dates["Grype"] == datetime(2026, 12, 7, 6, 29, 24, tzinfo=UTC), "naive: UTC"
    rows = stored(admin)
    assert set(rows) == {(one, IMAGE_A), (two, IMAGE_A), (two, IMAGE_B)}
    for row in rows.values():
        assert row.error is None and row.scanned_at is not None
        assert [f["id"] for f in json.loads(row.findings)][:2] == [
            "CVE-2022-48174",
            "CVE-2024-6119",
        ]
    assert json.loads(rows[(one, IMAGE_A)].containers) == [{"name": "web", "project": None}]

    # Nothing due: no database update, no scan.
    (tmp_path / "calls.log").unlink()
    scanner._pass(set())
    assert not (tmp_path / "calls.log").exists()

    # Asked for: every image of that host again, never copied from an older scan. A
    # removed container's image goes.
    apis["two"]._containers = [web]
    apis["two"].exported.clear()
    scanner._pass({(two, None)})
    assert set(stored(admin)) == {(one, IMAGE_A), (two, IMAGE_A)}
    assert apis["two"].exported == [IMAGE_A]
    calls = [c for c in (tmp_path / "calls.log").read_text().splitlines() if "status" not in c]
    assert len(calls) == 3 + 2

    # A day later both copies are due together, and one of them is scanned anew.
    old = (datetime.now(UTC) - timedelta(days=2)).replace(tzinfo=None).isoformat(" ")
    admin.sql("UPDATE image_scans SET scanned_at = ?", (old,))
    for api in apis.values():
        api.exported.clear()
    scanner._pass(set())
    assert apis["one"].exported + apis["two"].exported == [IMAGE_A], "one export, one copy"
    assert all(
        r.scanned_at > datetime.now(UTC) - timedelta(minutes=5) for r in stored(admin).values()
    )


async def test_due_images_follow_the_interval_and_none_without_one(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    one = add_host(admin, "one")
    apis = {"one": FakeApi([{"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1"}])}
    scanner = scanner_for(admin, monkeypatch, fake_tools(tmp_path), apis)
    admin.sql("UPDATE installation SET security_scan_hours = 0")
    scanner._pass(set())
    assert stored(admin) == {}, "only when asked"
    scanner._pass({(one, None)})
    assert stored(admin)[(one, IMAGE_A)].scanned_at is not None

    admin.sql("UPDATE installation SET security_scan_hours = 6")
    old = (datetime.now(UTC) - timedelta(hours=7)).replace(tzinfo=None).isoformat(" ")
    admin.sql("UPDATE image_scans SET scanned_at = ?", (old,))
    apis["one"].exported.clear()
    scanner._pass(set())
    assert apis["one"].exported == [IMAGE_A], "older than the interval"


async def test_images_scanned_at_different_times_come_back_into_one_pass(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    """Two hosts' copies of an image, scanned hours apart: once one is due the other goes
    along, so the image is exported once. One scanned recently waits for its own turn."""
    one, two = add_host(admin, "one"), add_host(admin, "two")
    web = {"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1"}
    apis = {"one": FakeApi([web]), "two": FakeApi([web, {"Names": ["/db"], "ImageID": IMAGE_B}])}
    scanner = scanner_for(admin, monkeypatch, fake_tools(tmp_path), apis)
    scanner._pass(set())

    def aged(host_id: int, image: str, hours: int) -> None:
        at = (datetime.now(UTC) - timedelta(hours=hours)).replace(tzinfo=None).isoformat(" ")
        admin.sql(
            "UPDATE image_scans SET scanned_at = ? WHERE host_id = ? AND image_id = ?",
            (at, host_id, image),
        )

    def exported() -> list[str]:
        for api in apis.values():
            api.exported.clear()
        scanner._pass(set())
        return apis["one"].exported + apis["two"].exported

    admin.sql("UPDATE installation SET security_scan_hours = 24")
    for host_id, image in ((one, IMAGE_A), (two, IMAGE_A), (two, IMAGE_B)):
        aged(host_id, image, 13)
    assert exported() == [], "past half the interval, but none is due"
    aged(one, IMAGE_A, 25)
    aged(two, IMAGE_B, 11)
    assert exported() == [IMAGE_A], "one export for both copies; the recent image waits"
    now = datetime.now(UTC)
    ages = {key: now - row.scanned_at for key, row in stored(admin).items()}
    assert ages[(two, IMAGE_A)] < timedelta(minutes=5) < ages[(two, IMAGE_B)]


async def test_a_failing_scanner_is_told_without_its_output(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    one = add_host(admin, "one")
    apis = {"one": FakeApi([{"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1"}])}
    scanner = scanner_for(admin, monkeypatch, fake_tools(tmp_path, trivy_exit=3), apis)
    scanner._pass({(one, None)})
    row = stored(admin)[(one, IMAGE_A)]
    assert row.error == "Trivy failed (exit 3)."
    assert {f["scanners"][0] for f in json.loads(row.findings)} == {"grype"}, "Grype's kept"

    # Tried again after an hour, not a whole day.
    apis["one"].exported.clear()
    scanner._pass(set())
    assert apis["one"].exported == []
    old = (datetime.now(UTC) - timedelta(minutes=61)).replace(tzinfo=None).isoformat(" ")
    admin.sql("UPDATE image_scans SET scanned_at = ?", (old,))
    scanner._pass(set())
    assert apis["one"].exported == [IMAGE_A]


async def test_nothing_is_exported_without_any_database(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    one = add_host(admin, "one")
    apis = {"one": FakeApi([{"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1"}])}
    tools = fake_tools(tmp_path, databases=False)
    scanner = scanner_for(admin, monkeypatch, tools, apis)
    scanner._pass({(one, None)})
    assert apis["one"].exported == []
    assert (
        stored(admin)[(one, IMAGE_A)].error == "No vulnerability database could be downloaded yet."
    )


async def test_a_host_failing_mid_pass_leaves_the_others_scanned(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    one, two = add_host(admin, "one"), add_host(admin, "two")
    web = {"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1"}
    apis = {"one": FakeApi([web]), "two": FakeApi([web])}
    scanner = scanner_for(admin, monkeypatch, fake_tools(tmp_path), apis)
    record = scanner._record

    def deleted_meanwhile(host_id: int, images: dict[str, Any]) -> Any:
        if host_id == one:
            raise RuntimeError("FOREIGN KEY constraint failed")
        return record(host_id, images)

    monkeypatch.setattr(scanner, "_record", deleted_meanwhile)
    scanner._pass(set())
    assert set(stored(admin)) == {(two, IMAGE_A)} and apis["two"].exported == [IMAGE_A]


async def test_a_host_that_cannot_be_read_keeps_its_rows(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    one = add_host(admin, "one")
    apis = {"one": FakeApi([{"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1"}])}
    scanner = scanner_for(admin, monkeypatch, fake_tools(tmp_path), apis)
    scanner._pass({(one, None)})

    def down(url: str, timeout: float | None = None) -> Any:
        raise OSError("no route")

    monkeypatch.setattr(scans.client, "open_client", down)
    scanner._pass({(one, None)})
    assert set(stored(admin)) == {(one, IMAGE_A)}


async def test_a_failed_scan_keeps_the_last_findings_in_view(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    one = add_host(admin, "one")
    apis = {"one": FakeApi([{"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1"}])}
    scanner = scanner_for(admin, monkeypatch, fake_tools(tmp_path), apis)
    scanner._pass({(one, None)})
    found = stored(admin)[(one, IMAGE_A)].findings

    def unreadable(image_id: str, chunk_size: int) -> Any:
        raise OSError("connection reset")

    monkeypatch.setattr(apis["one"], "get_image", unreadable)
    scanner._pass({(one, None)})
    row = stored(admin)[(one, IMAGE_A)]
    assert row.error == "The image could not be read from its host."
    assert row.findings == found and json.loads(row.summary)["fixable"] > 0
    page = (await admin.get(f"/security/{row.id}")).text
    assert "may be incomplete, or from an earlier scan" in page and "CVE-2022-48174" in page

    # Under a shutdown the same failure is no failure: nothing is stored.
    scanner._stop.set()
    with pytest.raises(scans.Stopped):
        scanner._scan("one", row, datetime.now(UTC))


async def test_a_host_disabled_during_a_pass_is_not_exported_from(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    one = add_host(admin, "one")
    apis = {"one": FakeApi([{"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1"}])}
    scanner = scanner_for(admin, monkeypatch, fake_tools(tmp_path), apis)
    update = scans.update_databases

    def disabling(tools: Tools, stop: threading.Event) -> list[str]:
        admin.sql("UPDATE hosts SET enabled = 0")
        return update(tools, stop)

    monkeypatch.setattr(scans, "update_databases", disabling)
    scanner._pass({(one, None)})
    assert apis["one"].exported == []
    assert stored(admin)[(one, IMAGE_A)].scanned_at is None


def test_no_database_update_without_room_for_it(monkeypatch, tmp_path: Path) -> None:
    tools = fake_tools(tmp_path)
    monkeypatch.setattr(
        scans.shutil, "disk_usage", lambda path: SimpleNamespace(free=scans.DB_ROOM - 1)
    )
    errors = scans.update_databases(tools, threading.Event())
    assert errors and "Too little free disk space" in errors[0]
    assert not (tmp_path / "calls.log").exists(), "neither scanner ran"


# THE PAGE


def add_scan(admin: Browser, host_id: int, image: str, findings: list[dict[str, Any]]) -> int:
    with admin.app.state.sessionmaker() as db, db.begin():
        row = ImageScan(
            host_id=host_id,
            image_id=IMAGE_A if "nginx" in image else IMAGE_B,
            image=image,
            containers=json.dumps([{"name": "web", "project": "site"}]),
            findings=json.dumps(findings),
            summary=json.dumps(scans.summary(findings)),
            scanned_at=datetime.now(UTC),
        )
        db.add(row)
        db.flush()
        return row.id


async def test_the_page_lists_images_worst_first_for_every_role(admin: Browser) -> None:
    host = add_host(admin, "one")
    found = merge(trivy_findings(TRIVY_REPORT))
    add_scan(admin, host, "<b>redis</b>:7", [])
    worst = add_scan(admin, host, "nginx:1", found)
    await add_user(admin, "viewer", "viewer")
    await admin.login("viewer")
    assert ">Security</a>" in (await admin.get("/")).text, "in the Docker menu"
    page = (await admin.get("/security")).text
    assert page.index("nginx:1") < page.index("&lt;b&gt;redis&lt;/b&gt;:7"), "worst first"
    assert "<b>redis" not in page
    assert "Scan now" not in page, "operators ask for scans"
    detail = (await admin.get(f"/security/{worst}")).text
    assert "CVE-2022-48174" in detail and "1.36.1-r1" in detail and "site/web" in detail
    nvd = "https://nvd.nist.gov/vuln/detail/CVE-2022-48174"
    assert f'href="{nvd}" target="_blank" rel="noopener noreferrer"' in detail
    assert (await admin.get("/security/999999")).status_code == 404
    assert (await admin.post("/security/scan", {"host": str(host)})).status_code == 403


async def test_operators_ask_for_a_scan_which_is_audited(admin: Browser) -> None:
    host = add_host(admin, "one")
    scanner = admin.app.state.scans
    await scanner.close()  # no pass takes the request meanwhile
    done = await admin.post("/security/scan", {"host": str(host)})
    assert done.status_code == 303 and done.headers["location"] == f"/security?host={host}"
    assert scanner.asked(host)
    again = await admin.post("/security/scan", {"host": "all"}, headers={"HX-Request": "true"})
    assert "a scan is asked for already" in again.text
    assert admin.sql("SELECT action, target FROM audit_events WHERE action = 'security.scan'") == [
        ("security.scan", f"host:{host}"),
        ("security.scan", f"host:{host}"),
    ]
    assert (await admin.post("/security/scan", {"host": "999999"})).status_code == 404
    off = add_host(admin, "off")
    admin.sql("UPDATE hosts SET enabled = 0 WHERE id = ?", (off,))
    told = await admin.post("/security/scan", {"host": str(off)}, headers={"HX-Request": "true"})
    assert "off: the host is disabled." in told.text and "alert-warning" in told.text
    assert not scanner.asked(off)
    page = (await admin.get(f"/security?host={host}")).text
    assert "A scan is asked for" in page and "disabled><span" in page


# ASKING AND TELLING


class FakeNotifier:
    def __init__(self) -> None:
        self.told: list[tuple[int, str, str, bool, str]] = []

    def alert(self, target_id: int, title: str, body: str, failure: bool, path: str = "/") -> None:
        self.told.append((target_id, title, body, failure, path))


async def test_new_critical_and_high_findings_are_told_once(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    one = add_host(admin, "one")
    apis = {"one": FakeApi([{"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1"}])}
    scanner = scanner_for(admin, monkeypatch, fake_tools(tmp_path), apis)
    notifier = FakeNotifier()
    scanner._notifier = notifier
    alerts = "SELECT target, outcome, details FROM audit_events WHERE action = 'alert.vulnerable'"

    # The first scan: every finding is new. No target set: the bell only.
    scanner._pass({(one, None)})
    [(target, outcome, details)] = admin.sql(alerts)
    text = json.loads(details)["text"]
    assert (target, outcome) == (f"host:{one}", "failure")
    assert text == "one: new 1 critical, 1 high vulnerabilities in 1 image."
    assert notifier.told == []
    bell = (await admin.get("/")).text
    assert text in bell and f"/security?host={one}" in bell

    # Found again: nothing new, nothing told.
    scanner._pass({(one, None)})
    assert len(admin.sql(alerts)) == 1

    # One new high finding after a scan without it, with a target: told there too.
    target = admin.sql(
        "INSERT INTO notification_targets (name, kind, url_enc, enabled, created_at)"
        " VALUES ('ops', 'url', 'x', 1, '2026-12-08') RETURNING id"
    )[0][0]
    admin.sql("UPDATE installation SET security_target_id = ?", (target,))
    kept = [
        f for f in json.loads(stored(admin)[(one, IMAGE_A)].findings) if f["severity"] != "high"
    ]
    admin.sql("UPDATE image_scans SET findings = ?", (json.dumps(kept),))
    scanner._pass({(one, None)})
    assert len(admin.sql(alerts)) == 2
    [(target_id, title, body, failure, path)] = notifier.told
    assert (target_id, failure, path) == (target, True, f"/security?host={one}")
    assert title == "drydock: one: new 1 high vulnerability in 1 image."
    assert body.splitlines()[1] == "nginx:1: 1 high"

    # A scan where one scanner failed tells nothing and keeps what is stored; the next
    # complete scan finds nothing new against it.
    trivy = Path(scanner._tools.trivy)
    working = trivy.read_text()
    trivy.write_text(working.replace("[ 0 = 0 ] || exit 0\n", "exit 3\n"))
    scanner._pass({(one, None)})
    row = stored(admin)[(one, IMAGE_A)]
    assert row.error and "CVE-2022-48174" in row.findings, "Trivy's critical one kept"
    trivy.write_text(working)
    scanner._pass({(one, None)})
    assert len(admin.sql(alerts)) == 2

    # An update: a new image ID under the same name is compared with its predecessor.
    apis["one"]._containers = [{"Names": ["/web"], "ImageID": IMAGE_B, "Image": "nginx:1"}]
    scanner._pass({(one, None)})
    assert set(stored(admin)) == {(one, IMAGE_B)}
    assert len(admin.sql(alerts)) == 2, "nothing new came with the update"


async def test_one_image_is_scanned_when_asked_for(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    one = add_host(admin, "one")
    apis = {
        "one": FakeApi(
            [
                {"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1"},
                {"Names": ["/db"], "ImageID": IMAGE_B, "Image": "redis:7"},
            ]
        )
    }
    scanner = scanner_for(admin, monkeypatch, fake_tools(tmp_path), apis)
    admin.sql("UPDATE installation SET security_scan_hours = 0")
    scanner._pass({(one, None)})
    apis["one"].exported.clear()
    (tmp_path / "calls.log").unlink()
    row = stored(admin)[(one, IMAGE_B)]
    scanner._pass({(one, row.id)})
    assert apis["one"].exported == [IMAGE_B]
    assert "--download-db-only" in (tmp_path / "calls.log").read_text(), "databases first"

    # Another image that was never scanned waits until it is asked for itself.
    admin.sql("UPDATE image_scans SET scanned_at = NULL WHERE image_id = ?", (IMAGE_A,))
    apis["one"].exported.clear()
    scanner._pass({(one, row.id)})
    assert apis["one"].exported == [IMAGE_B]


async def test_an_image_whose_tag_moved_keeps_its_name_for_its_successor(admin: Browser) -> None:
    one = add_host(admin, "one")
    record = admin.app.state.scans._record
    record(one, {IMAGE_A: {"image": "nginx:1", "containers": []}})
    admin.sql("UPDATE image_scans SET findings = '[1]', scanned_at = '2026-12-01 00:00:00'")
    record(one, {IMAGE_A: {"image": IMAGE_A[7:19], "containers": []}})  # its tag was pulled anew
    assert stored(admin)[(one, IMAGE_A)].image == "nginx:1"
    record(one, {IMAGE_B: {"image": "nginx:1", "containers": []}})
    assert stored(admin)[(one, IMAGE_B)].findings == "[1]", "compared with its predecessor"


def test_asking_again_is_limited_per_host_and_image(monkeypatch) -> None:
    scanner = Scanner(None, None, None)  # type: ignore[arg-type]
    now = [1000.0]
    monkeypatch.setattr(scans.time, "monotonic", lambda: now[0])
    assert scanner.scan_now(1, 7) == 0, "one image is its own ask"
    assert scanner.scan_now(1) == 0 and scanner.asked(1)
    assert scanner.scan_now(1) == -1, "asked already"
    assert scanner.scan_now(1, 8) == -1, "the host's pending ask covers its images"
    scanner._asked.clear()  # the pass took them
    now[0] += 60
    assert scanner.scan_now(1) == scans.MANUAL_EVERY - 60
    assert scanner.scan_now(2) == 0, "another host"
    now[0] += scans.MANUAL_EVERY
    assert scanner.scan_now(1, 7) == 0 and scanner.scan_now(1) == 0


async def test_operators_ask_for_one_image_and_are_told_to_wait(admin: Browser) -> None:
    host = add_host(admin, "one")
    scan_id = add_scan(admin, host, "nginx:1", [])
    scanner = admin.app.state.scans
    await scanner.close()  # no pass takes the request meanwhile
    page = (await admin.get(f"/security?host={host}")).text
    assert f'name="scan_id" value="{scan_id}"' in page and "at most every 15 minutes" in page
    form = {"host": str(host), "scan_id": str(scan_id)}
    htmx = {"HX-Request": "true"}
    asked = await admin.post("/security/scan", form, headers=htmx)
    assert "nginx:1 on one: scan asked for." in asked.text and scanner.asked(host, scan_id)
    scanner._asked.clear()  # the pass took it
    limited = await admin.post("/security/scan", form, headers=htmx)
    assert "at most every 15 minutes; ask again in 15 minutes." in limited.text
    assert "alert-warning" in limited.text
    details = [
        json.loads(d)
        for (d,) in admin.sql("SELECT details FROM audit_events WHERE action = 'security.scan'")
    ]
    assert details[0]["image"] == "nginx:1" and details[1]["wait_seconds"] > 0
    for wrong in ("999999", "x", "1" * 12):
        missing = await admin.post("/security/scan", form | {"scan_id": wrong})
        assert missing.status_code == 404

    await add_user(admin, "viewer", "viewer")
    await admin.login("viewer")
    page = (await admin.get(f"/security?host={host}")).text
    assert 'name="scan_id"' not in page and "at most every" not in page


async def test_a_scanner_failing_every_time_keeps_its_findings_and_the_other_is_told(
    admin: Browser, monkeypatch, tmp_path: Path
) -> None:
    one = add_host(admin, "one")
    apis = {"one": FakeApi([{"Names": ["/web"], "ImageID": IMAGE_A, "Image": "nginx:1"}])}
    scanner = scanner_for(admin, monkeypatch, fake_tools(tmp_path), apis)
    alerts = "SELECT details FROM audit_events WHERE action = 'alert.vulnerable'"
    scanner._pass({(one, None)})
    assert len(admin.sql(alerts)) == 1

    # Grype fails from now on; Trivy finds one more high vulnerability.
    grype = tmp_path / "grype"
    grype.write_text(grype.read_text().replace(f"cat {tmp_path / 'grype.json'}", "exit 2"))
    report = json.loads((tmp_path / "trivy.json").read_text())
    report["Results"][0]["Vulnerabilities"].append(
        {
            "VulnerabilityID": "CVE-2026-9",
            "PkgName": "zlib",
            "InstalledVersion": "1",
            "Severity": "HIGH",
        }
    )
    (tmp_path / "trivy.json").write_text(json.dumps(report))
    for _ in range(2):
        scanner._pass({(one, None)})
    row = stored(admin)[(one, IMAGE_A)]
    ids = {f["id"] for f in json.loads(row.findings)}
    assert row.error == "Grype failed (exit 2)."
    assert ids == {"CVE-2022-48174", "CVE-2024-6119", "CVE-2025-1", "CVE-2026-9"}, "Grype's kept"
    texts = [json.loads(d)["text"] for (d,) in admin.sql(alerts)]
    assert texts[1:] == ["one: new 1 high vulnerability in 1 image."], "told once"
    # Grype rates CVE-2024-6119 high, Trivy medium: still high without Grype, so its
    # return tells nothing.
    severities = {f["id"]: f["severity"] for f in json.loads(row.findings)}
    assert severities["CVE-2024-6119"] == "high"
    grype.write_text(grype.read_text().replace("exit 2", f"cat {tmp_path / 'grype.json'}"))
    scanner._pass({(one, None)})
    assert stored(admin)[(one, IMAGE_A)].error is None and len(admin.sql(alerts)) == 2


def test_finding_ids_link_to_an_advisory() -> None:
    assert advisory("cve-2025-10585") == "https://nvd.nist.gov/vuln/detail/CVE-2025-10585"
    assert advisory("GHSA-abcd-1234-wxyz") == "https://osv.dev/vulnerability/GHSA-abcd-1234-wxyz"
    assert advisory("RHSA-2024:1234") == "https://osv.dev/vulnerability/RHSA-2024:1234"
    debian = "https://security-tracker.debian.org/tracker/TEMP-0290435-0B57B5"
    assert advisory("TEMP-0290435-0B57B5") == debian
    odd = ("", "x", "CVE-1/../evil", "javascript:alert(1)", "GHSA-1?a=b", "CVE-1 2", 'a-"<b>')
    for vuln_id in (*odd, None, 42):
        assert advisory(vuln_id) == "", vuln_id
