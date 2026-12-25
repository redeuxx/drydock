"""The scheduled image prune: its settings, when it waits, and what it records. Docker's side
is faked (hosts/images.py prune: test_status.py)."""

import asyncio
import json
import re
import threading
from datetime import timedelta

import pytest

from drydock.hosts import images
from drydock.hosts.client import DockerUnavailable
from drydock.hosts.manager import HostUnavailable
from drydock.jobs import scheduler as scheduler_module
from drydock.jobs.scheduler import PRUNE_ID
from drydock.models import Run, UpdatePolicy, utcnow
from tests.conftest import Browser, add_user
from tests.test_jobs import add_host, add_job

pytestmark = pytest.mark.anyio


def form(**fields: str | list[str]) -> dict[str, str | list[str]]:
    return {
        "update_check_hours": "6",
        "image_prune_repeat": "weekly",
        "image_prune_weekday": "0",
        "image_prune_dom": "1",
        "image_prune_time": "04:05",
        "image_prune_mode": "dangling",
    } | fields


def saved(admin: Browser) -> tuple:
    return admin.sql("SELECT image_prune_cron, image_prune_mode FROM installation")[0]


async def test_admins_schedule_a_prune_with_a_recent_password(admin: Browser) -> None:
    sched = admin.app.state.scheduler
    page = (await admin.get("/settings")).text
    assert '<option value="off" selected>Never</option>' in page and "Next prune" not in page
    assert sched.next_prune_time() is None

    assert (await admin.post("/settings", form())).status_code == 303
    assert saved(admin) == ("5 4 * * 0", "dangling")
    fire = sched.next_prune_time()
    assert (fire.weekday(), fire.hour, fire.minute) == (6, 4, 5), "a Sunday"
    page = (await admin.get("/settings")).text
    assert '<option value="weekly" selected>Once a week</option>' in page
    assert '<option value="0" selected>Sun</option>' in page
    assert 'value="04:05"' in page and "Next prune" in page
    ((details,),) = admin.sql("SELECT details FROM audit_events WHERE action = 'settings.update'")
    assert json.loads(details)["image_prune"] == "5 4 * * 0"

    # Another schedule's change keeps it, and an older page's form does too.
    await add_job(admin, "nightly", schedule="1", cron="0 3 * * *", timezone="UTC")
    assert (await admin.post("/settings", {"update_check_hours": "3"})).status_code == 303
    assert sched.next_prune_time() == fire and saved(admin) == ("5 4 * * 0", "dangling")

    for wrong in (
        {"image_prune_time": "24:00"},
        {"image_prune_time": "4:05"},
        {"image_prune_time": "0٤:05"},
        {"image_prune_repeat": "yearly"},
        {"image_prune_weekday": "8"},
        {"image_prune_weekday": "* * *"},
        {"image_prune_repeat": "days"},
        {"image_prune_repeat": "days", "image_prune_days": ["7", "x"]},
        {"image_prune_repeat": "monthly", "image_prune_dom": "31"},
        {"image_prune_repeat": "monthly", "image_prune_dom": "9" * 5000},
        {"image_prune_repeat": "monthly", "image_prune_dom": "0" * 5000 + "1"},
        {"image_prune_mode": "everything"},
    ):
        refused = await admin.post("/settings", form(**wrong))
        assert refused.status_code == 422 and "Settings not saved. Prune images:" in refused.text, (
            wrong
        )
    assert saved(admin) == ("5 4 * * 0", "dangling")

    # Changing it needs the password again, as pruning by hand does; saving the rest of the
    # page, or turning it off, does not.
    admin.sql("UPDATE sessions SET reauth_at = NULL")
    stale = await admin.post("/settings", form(image_prune_mode="unused"))
    assert stale.status_code == 403 and "Re-enter your password" in stale.text
    assert saved(admin) == ("5 4 * * 0", "dangling")
    assert (await admin.post("/settings", form())).status_code == 303
    assert (await admin.post("/settings", form(image_prune_repeat="off"))).status_code == 303
    assert saved(admin)[0] is None and sched.next_prune_time() is None


@pytest.mark.parametrize(
    ("fields", "cron", "shown"),
    [
        ({"image_prune_repeat": "daily"}, "5 4 * * *", "daily"),
        ({"image_prune_repeat": "days", "image_prune_days": ["5", "1"]}, "5 4 * * 1,5", "days"),
        ({"image_prune_repeat": "weekly", "image_prune_weekday": "3"}, "5 4 * * 3", "weekly"),
        ({"image_prune_repeat": "monthly", "image_prune_dom": "15"}, "5 4 15 * *", "monthly"),
        # The same days however they were chosen.
        ({"image_prune_repeat": "days", "image_prune_days": list("0123456")}, "5 4 * * *", "daily"),
    ],
)
async def test_each_kind_of_schedule_is_saved_and_shown_again(
    admin: Browser, fields: dict, cron: str, shown: str
) -> None:
    assert (await admin.post("/settings", form(**fields))).status_code == 303
    assert saved(admin)[0] == cron and admin.app.state.scheduler.next_prune_time() is not None
    page = (await admin.get("/settings")).text
    assert f'<option value="{shown}" selected>' in page
    ticked = re.findall(r'name="image_prune_days" value="(\d)"[^>]* checked', page)
    assert ticked == {"daily": list("1234560"), "days": ["1", "5"], "weekly": ["3"]}.get(
        shown, list("1234560")
    )
    if shown == "monthly":
        assert '<option value="15" selected>15</option>' in page


async def test_a_refused_schedule_keeps_what_was_chosen(admin: Browser) -> None:
    chosen = {"image_prune_repeat": "days", "image_prune_days": ["2"], "image_prune_time": "25:00"}
    refused = await admin.post("/settings", form(**chosen, image_prune_mode="unused"))
    assert refused.status_code == 422 and "Enter a time of day" in refused.text
    assert '<option value="days" selected>' in refused.text
    assert re.search(r'name="image_prune_days" value="2"[^>]* checked', refused.text)
    assert '<option value="unused" selected>' in refused.text and saved(admin)[0] is None


@pytest.fixture
def pruned(admin: Browser, monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str]]:
    """(host, mode) of each prune, on two enabled hosts and a disabled one; no waits."""
    calls: list[tuple[str, str]] = []
    for name in ("alpha", "beta", "off"):
        add_host(admin, name)
    admin.sql("UPDATE hosts SET enabled = 0 WHERE name = 'off'")
    admin.sql("UPDATE installation SET image_prune_cron = '5 4 * * *'")
    monkeypatch.setattr(scheduler_module, "PRUNE_SETTLE", 0)
    monkeypatch.setattr(scheduler_module, "PRUNE_RETRY", 0.01)

    def prune_host(host, mode: str) -> tuple[int, int, str | None]:
        calls.append((host.name, mode))
        return 3, 2048, None

    monkeypatch.setattr(admin.app.state.scheduler, "_prune_host", prune_host)
    return calls


async def test_every_enabled_host_is_pruned_and_a_failure_rings(
    admin: Browser, pruned: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    sched = admin.app.state.scheduler
    await sched._prune_images()
    assert pruned == [("alpha", "dangling"), ("beta", "dangling")]
    audited = "SELECT actor, outcome, details FROM audit_events WHERE action = 'image.prune'"
    events = admin.sql(audited)
    assert len(events) == 2
    for actor, outcome, details in events:
        found = json.loads(details)
        assert (actor, outcome) == (None, "success")
        assert (found["removed"], found["reclaimed"]) == (3, 2048)
    assert "image prune" not in (await admin.get("/feed")).text, "success rings no bell"

    admin.sql("UPDATE installation SET image_prune_mode = 'unused'")
    refused = lambda host, mode: (0, 0, "Docker is pruning already.")  # noqa: E731
    monkeypatch.setattr(sched, "_prune_host", refused)
    await sched._prune_images()
    assert [outcome for _, outcome, _ in admin.sql(audited)[2:]] == ["failure"] * 2
    feed = (await admin.get("/feed")).text
    assert "alpha: the scheduled image prune failed. Docker is pruning already." in feed
    ((host_id,),) = admin.sql("SELECT id FROM hosts WHERE name = 'alpha'")
    assert f'href="/images?host={host_id}"' in feed
    await add_user(admin, "runner", "operator")
    await admin.login("runner")
    assert "image prune" not in (await admin.get("/feed")).text


async def test_it_waits_for_runs_and_updates_about_to_start(
    admin: Browser, pruned: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    sched = admin.app.state.scheduler
    with admin.app.state.sessionmaker() as db, db.begin():
        db.add(Run(kind="update", status="running"))
    looks: list[int] = []
    real = sched._run_active

    def look() -> bool:
        looks.append(1)
        if len(looks) == 3:
            admin.sql("UPDATE runs SET status = 'done'")
        return real()

    monkeypatch.setattr(sched, "_run_active", look)
    await sched._prune_images()
    assert len(looks) == 4 and len(pruned) == 2, "after the run ended, on both hosts"

    # It gives up in the end, and says so.
    pruned.clear()
    admin.sql("UPDATE runs SET status = 'running'")
    monkeypatch.setattr(sched, "_run_active", real)
    monkeypatch.setattr(scheduler_module, "PRUNE_GIVE_UP", 0)
    await sched._prune_images()
    assert pruned == [] and "did not finish" in (await admin.get("/feed")).text


async def test_turning_it_off_ends_the_wait_without_a_bell(
    admin: Browser, pruned: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    sched = admin.app.state.scheduler

    def look() -> bool:
        admin.sql("UPDATE installation SET image_prune_cron = NULL")
        return True

    monkeypatch.setattr(sched, "_run_active", look)
    await asyncio.wait_for(sched._prune_images(), 10)
    assert pruned == [] and "image prune" not in (await admin.get("/feed")).text


async def test_a_host_that_breaks_does_not_stop_the_next(
    admin: Browser, pruned: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    sched = admin.app.state.scheduler
    looks: list[int] = []

    def look() -> bool:
        looks.append(1)
        if len(looks) == 1:
            raise RuntimeError("database is locked")
        return False

    monkeypatch.setattr(sched, "_run_active", look)
    await sched._prune_images()
    assert pruned == [("beta", "dangling")]
    feed = (await admin.get("/feed")).text
    assert "alpha: the scheduled image prune failed." in feed and "locked" not in feed


@pytest.mark.parametrize("recorded", [True, False])
async def test_a_prune_cut_off_by_shutdown_ends_and_is_audited(
    admin: Browser, pruned: list, monkeypatch: pytest.MonkeyPatch, recorded: bool
) -> None:
    sched = admin.app.state.scheduler
    started, release = threading.Event(), threading.Event()

    def slow(host, mode: str) -> tuple[int, int, str | None]:
        started.set()
        release.wait(10)
        return 1, 1, None

    def locked(*args: object) -> None:
        raise RuntimeError("database is locked")

    monkeypatch.setattr(sched, "_prune_host", slow)
    if not recorded:
        monkeypatch.setattr(sched, "_record_prune", locked)
    task = asyncio.create_task(sched._prune_images())
    try:
        assert await asyncio.to_thread(started.wait, 10)
        await asyncio.wait_for(sched.shutdown(), 10)
        assert task.cancelled(), "even when it cannot be recorded"
    finally:
        release.set()
    events = admin.sql("SELECT details FROM audit_events WHERE action = 'image.prune'")
    assert len(events) == int(recorded), "the first host only"
    assert all("Drydock stopped before it ended." in details for (details,) in events)


async def test_an_update_policy_due_soon_is_in_the_way(admin: Browser) -> None:
    sched = admin.app.state.scheduler
    policy = UpdatePolicy(
        name="p", host_id=add_host(admin), target_type="stack", target="app", cron="0 4 * * *"
    )
    with admin.app.state.sessionmaker() as db, db.begin():
        db.add(policy)
    await sched.rebuild()
    ((policy_id,),) = admin.sql("SELECT id FROM update_policies")
    job = sched._scheduler.get_job(f"update:{policy_id}")
    job.modify(next_run_time=utcnow() + timedelta(minutes=30))
    assert not sched._update_due()
    job.modify(next_run_time=utcnow() + timedelta(minutes=4))
    assert sched._update_due()


async def test_turned_off_or_a_host_disabled_while_it_waits(
    admin: Browser, pruned: list, monkeypatch: pytest.MonkeyPatch
) -> None:
    sched = admin.app.state.scheduler
    (alpha, beta) = (row[0] for row in admin.sql("SELECT id FROM hosts WHERE enabled ORDER BY id"))
    monkeypatch.setattr(sched, "_enabled_hosts", lambda: [alpha, 999, beta])
    admin.sql("UPDATE hosts SET enabled = 0 WHERE id = ?", (alpha,))
    await sched._prune_images()
    assert pruned == [("beta", "dangling")]
    admin.sql("UPDATE installation SET image_prune_cron = NULL")
    await sched._prune_images()
    assert len(pruned) == 1


@pytest.mark.parametrize(
    ("raised", "told"),
    [
        (HostUnavailable("ssh backup@203.0.113.9 refused"), "Drydock is not connected"),
        (DockerUnavailable("tcp://203.0.113.9"), "Cannot reach the Docker daemon."),
        (RuntimeError("203.0.113.9"), "see the server log"),
    ],
)
async def test_a_host_that_cannot_be_reached_is_told_without_its_address(
    admin: Browser, monkeypatch: pytest.MonkeyPatch, raised: Exception, told: str
) -> None:
    def unreachable(*args: object, **kwargs: object) -> None:
        raise raised

    monkeypatch.setattr(scheduler_module, "open_client", unreachable)
    host = type("H", (), {"id": 1, "enabled": True, "kind": "local", "docker_url": "tcp://x"})()
    removed, reclaimed, error = admin.app.state.scheduler._prune_host(host, "dangling")
    assert (removed, reclaimed) == (0, 0) and told in error and "203.0.113.9" not in error


async def test_a_schedule_that_is_not_valid_is_left_out(admin: Browser) -> None:
    sched = admin.app.state.scheduler
    admin.sql("UPDATE installation SET image_prune_cron = '5 4 * * *'")
    await sched.rebuild()
    assert sched._scheduler.get_job(PRUNE_ID) is not None
    admin.sql("UPDATE installation SET image_prune_cron = 'x'")
    await sched.rebuild()
    assert sched._scheduler.get_job(PRUNE_ID) is None
    page = await admin.get("/settings")
    assert page.status_code == 200 and "selected>Never</option>" in page.text, "to be put right"
    assert set(images.PRUNES) == {"dangling", "unused"}
