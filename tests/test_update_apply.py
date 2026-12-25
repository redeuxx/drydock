"""Planning an update and judging the new containers, without a daemon (the daemon side,
with a local registry: test_updates_docker.py), and the containers page's Update."""

import threading
from datetime import UTC, datetime
from typing import Any

import docker.errors
import pytest
import requests

from drydock.hosts.helper import helper_labels
from drydock.restore.apply import ApplyError
from drydock.updates import apply as update_apply
from drydock.updates import versions
from drydock.updates.apply import UpdateError, plan_update, settled, unchecked_error
from drydock.updates.check import HostChecks, Verdict
from tests.conftest import Browser, add_user
from tests.test_status import a_host_with_containers

pytestmark = pytest.mark.anyio

OLD = "sha256:" + "1" * 64
NEW = "sha256:" + "2" * 64
WEB = "a" * 64


def inspect(cid: str, image: str = "nginx:1.27", **extra: Any) -> dict[str, Any]:
    config = {"Image": image, "Labels": extra.pop("labels", {}), "Cmd": ["nginx"]}
    return {
        "Id": cid,
        "Name": f"/c{cid[:4]}",
        "Image": "sha256:" + cid[:1] * 64,
        "Config": config,
        "HostConfig": {"Binds": ["data:/data", "/srv/conf:/etc/x:ro"]},
        "Mounts": [{"Type": "volume", "Name": "data", "Destination": "/data"}],
        "NetworkSettings": {"Networks": {"bridge": {}}},
        "State": {"Running": True, "Status": "running"},
    } | extra


class Api:
    def __init__(self, boxes: dict[str, dict[str, Any]], latest: str = NEW) -> None:
        self.boxes = boxes
        self.latest = latest

    def containers(self, all: bool) -> list[dict[str, Any]]:
        return [
            {"Id": cid, "Names": [info["Name"]], "HostConfig": info.get("HostConfig") or {}}
            for cid, info in self.boxes.items()
        ]

    def inspect_container(self, cid: str) -> dict[str, Any]:
        if cid not in self.boxes:
            raise docker.errors.NotFound("gone")
        return self.boxes[cid]

    def inspect_image(self, image_id: str) -> dict[str, Any]:
        return {"RepoDigests": [f"nginx@{OLD}"]}

    def _url(self, path: str, *args: str) -> str:
        return path.format(*args)

    def _get(self, url: str, timeout: float) -> str:
        if self.latest == "fail":
            raise requests.ConnectionError("x")
        if self.latest == "denied":
            raise docker.errors.APIError("x", response=type("R", (), {"status_code": 401})())
        return url

    def _result(self, response: str, json: bool) -> dict[str, Any]:
        return {"Descriptor": {"digest": self.latest}}


def test_the_plan_pulls_by_digest_and_makes_the_container_again() -> None:
    api = Api({WEB: inspect(WEB, labels={"com.docker.compose.project": "app"})})
    planned = plan_update(api, 3, [WEB], frozenset(), "1.47")
    plan = planned.plan
    assert plan is not None and plan.recreate and plan.mode == "overwrite"
    (image,) = plan.images
    assert (image.action, image.pull, image.refs) == ("pull", f"nginx@{NEW}", ("nginx:1.27",))
    (original,) = plan.originals
    assert (original.name, original.old_name, original.stop_timeout) == (
        "caaaa",
        "caaaa-drydock-old",
        10,
    )
    (step,) = plan.containers
    assert step.body["Image"] == "nginx:1.27" and step.image_entry is None, "the tag, not an ID"
    assert step.body["HostConfig"]["Binds"] == ["data:/data", "/srv/conf:/etc/x:ro"]
    assert step.start and plan.projects == ("app",)
    assert set(plan.lock_keys) == {
        WEB,
        "name:3:container:caaaa",
        "name:3:project:app",
        "name:3:image:nginx:1.27",
    }
    (change,) = planned.changes
    assert (change.name, change.old, change.new) == ("caaaa", OLD, NEW)
    assert (change.old_ref, change.new_ref, change.new_version) == ("nginx:1.27",) * 2 + ("",)
    assert plan.bind_sources == () and plan.data == () and plan.wipes == ()


def test_what_is_left_alone_and_what_is_refused() -> None:
    pinned, current, helper, own = "b" * 64, "c" * 64, "d" * 64, "e" * 64
    api = Api(
        {
            pinned: inspect(pinned, image=f"nginx@{OLD}"),
            current: inspect(current),
            helper: inspect(helper, labels=helper_labels("x")),
            own: inspect(own),
        },
        latest=OLD,
    )
    planned = plan_update(api, 1, [pinned, current], frozenset(), "1.47")
    assert planned.plan is None
    assert planned.notes == (
        "cbbbb: pinned by digest or image ID, so not updated.",
        "ccccc: already runs the newest nginx:1.27.",
    )
    assert [(c.name, c.old, c.new, c.old_ref) for c in planned.current] == [
        ("cbbbb", OLD, OLD, ""),
        ("ccccc", OLD, OLD, "nginx:1.27"),
    ], "what is left as it is, with the image it runs"
    for cid, message in [
        (own, "drydock does not update itself"),
        (helper, "helper containers are left to drydock"),
        ("f" * 64, "no longer exists"),
    ]:
        with pytest.raises(UpdateError, match=message):
            plan_update(api, 1, [cid], frozenset({own}), "1.47")
    with pytest.raises(UpdateError, match="registry lookup failed"):
        plan_update(Api({WEB: inspect(WEB)}, latest="fail"), 1, [WEB], frozenset(), "1.47")


def test_a_second_plan_reuses_the_answers_of_the_first() -> None:
    api = Api({WEB: inspect(WEB)})
    known: update_apply.Known = {}
    first = plan_update(api, 1, [WEB], frozenset(), "1.47", known=known)
    api.latest = "fail"  # the registry refuses from now on
    again = plan_update(api, 1, [WEB], frozenset(), "1.47", retry=False, known=known)
    assert again.changes == first.changes and not again.unchecked
    # Another run gave the container another image meanwhile: the answer may be older than
    # that image, so the registry is asked again.
    api.boxes[WEB]["Image"] = "sha256:" + "9" * 64
    with pytest.raises(UpdateError, match="registry lookup failed"):
        plan_update(api, 1, [WEB], frozenset(), "1.47", retry=False, known=known)


def test_a_second_plan_asks_again_once_the_tag_moved_on_the_host() -> None:
    """Another container's update moved the shared tag: the kept answer may be older."""

    class Local(Api):
        tagged = "sha256:" + "7" * 64

        def inspect_image(self, ref: str) -> dict[str, Any]:
            return super().inspect_image(ref) | {"Id": self.tagged if ref == "nginx:1.27" else ref}

    api = Local({WEB: inspect(WEB)})
    known: update_apply.Known = {}
    plan_update(api, 1, [WEB], frozenset(), "1.47", known=known)
    api.latest = "sha256:" + "3" * 64
    api.tagged = "sha256:" + "8" * 64
    (change,) = plan_update(api, 1, [WEB], frozenset(), "1.47", known=known).changes
    assert change.new == api.latest


def test_a_second_plan_keeps_a_refusal_of_the_first() -> None:
    """Its container was not locked: an answer now would add one the run does not hold."""
    api = Api({WEB: inspect(WEB)}, latest="fail")
    known: update_apply.Known = {}
    first = plan_update(api, 1, [WEB], frozenset(), "1.47", stack=True, known=known)
    api.latest = NEW
    again = plan_update(api, 1, [WEB], frozenset(), "1.47", stack=True, retry=False, known=known)
    assert first.unchecked == again.unchecked == ("caaaa",) and again.plan is None


class States:
    """inspect_container answers from a list of states, the last one repeating."""

    def __init__(self, states: list[dict[str, Any]], health: bool = False) -> None:
        self.states = states
        self.health = health

    def inspect_container(self, cid: str) -> dict[str, Any]:
        state = self.states.pop(0) if len(self.states) > 1 else self.states[0]
        test = ["CMD", "true"] if self.health else []
        return {
            "Name": "/web",
            # A quick healthcheck: its own timing allows a few milliseconds.
            "Config": {
                "Healthcheck": {"Test": test, "Interval": 10**6, "Timeout": 10**6, "Retries": 1}
            },
            "State": state,
            "RestartCount": state.get("restarts", 0),
        }


def run(api: Any, **kwargs: Any) -> None:
    settled(api, [WEB], threading.Event(), lambda line: None, **kwargs)


def test_a_container_without_a_healthcheck_must_keep_running() -> None:
    up = {"Running": True}
    run(States([up]), settle=0.3)
    with pytest.raises(ApplyError, match="stopped after the update"):
        run(States([up, up, {"Running": False}]), settle=5)
    with pytest.raises(ApplyError, match="restarted after the update"):
        run(States([up, up, {"Running": True, "restarts": 1}]), settle=5)


def test_a_container_with_a_healthcheck_must_become_healthy(monkeypatch) -> None:
    monkeypatch.setattr(update_apply, "POLL", 0.01)
    starting = {"Running": True, "Health": {"Status": "starting"}}
    run(States([starting, starting, {"Running": True, "Health": {"Status": "healthy"}}], True))
    with pytest.raises(ApplyError, match="unhealthy"):
        run(States([starting, {"Running": True, "Health": {"Status": "unhealthy"}}], True))
    with pytest.raises(ApplyError, match="not healthy in time"):
        run(States([starting], True), health_wait=0.05)


# THE CONTAINERS PAGE


async def test_update_is_for_operators_audited_and_opens_its_run(
    admin: Browser, monkeypatch
) -> None:
    _, host_id = await a_host_with_containers(admin, monkeypatch)
    admin.app.state.updates._results[host_id] = HostChecks(
        datetime.now(UTC), {WEB: Verdict("update", "newer", "nginx:1.27", NEW)}
    )
    submitted: list[tuple] = []

    async def submit_update(host, ids, by, label) -> int:
        submitted.append((host, ids, by, label))
        return 77

    monkeypatch.setattr(admin.app.state.dispatcher, "submit_update", submit_update)
    page = (await admin.get(f"/containers?host={host_id}")).text
    assert 'commandfor="ctr-1-update"' in page or "-update" in page
    assert f'name="container" value="{WEB}"' in page and "sha256:222222222222<" in page
    form = {"host": str(host_id), "container": WEB}
    assert (await admin.post("/containers/update", form, csrf=False)).status_code == 403
    await add_user(admin, "watcher", "viewer")
    await admin.login("watcher")
    assert (await admin.post("/containers/update", form)).status_code == 403
    await admin.login("admin")
    done = await admin.post("/containers/update", form)
    assert done.status_code == 303 and done.headers["location"] == "/runs/77"
    assert submitted == [(host_id, [WEB], "admin", "web")]
    assert admin.sql(
        "SELECT target, outcome, details FROM audit_events WHERE action = 'container.update'"
    ) == [("container:web", "success", '{"host": "rigel", "run_id": 77}')]
    assert (await admin.post("/containers/update", form | {"container": "../x"})).status_code == 422


def test_what_the_old_image_set_is_left_to_the_new_one() -> None:
    image = {
        "Config": {
            "Env": ["PATH=/usr/bin", "NGINX_VERSION=1.27.1"],
            "Cmd": ["nginx", "-g", "daemon off;"],
            "Entrypoint": ["/docker-entrypoint.sh"],
            "Labels": {"org.opencontainers.image.version": "1.27.1"},
            "ExposedPorts": {"80/tcp": {}},
        }
    }
    body = {
        "Image": "nginx:1.27",
        "Env": ["PATH=/usr/bin", "NGINX_VERSION=1.27.1", "SECRET=x"],
        "Cmd": ["nginx", "-g", "daemon off;"],
        "Entrypoint": ["/my-entrypoint.sh"],
        "Labels": {"org.opencontainers.image.version": "1.27.1", "com.docker.compose.project": "a"},
        "ExposedPorts": {"80/tcp": {}, "9000/tcp": {}},
        "HostConfig": {"Binds": []},
    }
    out = update_apply.without_image_defaults(body, image)
    assert out["Env"] == ["SECRET=x"]
    assert out["Cmd"] == body["Cmd"], "Docker gives no image's command beside an own entrypoint"
    assert out["Entrypoint"] == ["/my-entrypoint.sh"], "set by the container: kept"
    assert out["Labels"] == {"com.docker.compose.project": "a"}
    assert out["ExposedPorts"] == {"9000/tcp": {}}
    assert out["Image"] == "nginx:1.27" and out["HostConfig"] == {"Binds": []}
    inherited = update_apply.without_image_defaults(
        body | {"Entrypoint": ["/docker-entrypoint.sh"]}, image
    )
    assert "Entrypoint" not in inherited and "Cmd" not in inherited, "both the image's"
    cleared = update_apply.without_image_defaults(body | {"Entrypoint": None}, image)
    assert cleared["Entrypoint"] == [""] and cleared["Cmd"] == body["Cmd"], "stays cleared"


def test_an_image_built_on_the_host_is_never_updated_from_a_registry() -> None:
    class Local(Api):
        def inspect_image(self, ref: str) -> dict[str, Any]:
            return {"Id": "sha256:" + "a" * 64, "RepoDigests": []}

    planned = plan_update(Local({WEB: inspect(WEB)}), 1, [WEB], frozenset(), "1.47")
    assert planned.plan is None
    assert planned.notes == ("caaaa: built on the host (no registry digest), so not updated.",)


def test_a_stack_member_waits_for_its_updated_healthy_dependencies() -> None:
    db, app, side = "d" * 64, "e" * 64, "f" * 64
    api = Api({db: inspect(db), app: inspect(app), side: inspect(side, image=f"x@{OLD}")})
    planned = plan_update(
        api, 1, [db, side, app], frozenset(), "1.47", {app: (db, side), side: (db,)}
    )
    plan = planned.plan
    assert plan is not None
    assert [s.name for s in plan.containers] == ["cdddd", "ceeee"], "the pinned one stays"
    assert plan.containers[1].wait_healthy == ("cdddd",), "only what is made again is waited for"
    assert [o.name for o in plan.originals] == ["ceeee", "cdddd"], "dependents stop first"
    assert len(plan.images) == 1, "one pull for one reference"


async def test_stack_update_is_for_operators_audited_and_opens_its_run(
    admin: Browser, monkeypatch
) -> None:
    _, host_id = await a_host_with_containers(admin, monkeypatch)
    admin.app.state.updates._results[host_id] = HostChecks(
        datetime.now(UTC), {"b" * 64: Verdict("update", "newer", "postgres:17", NEW)}
    )
    submitted: list[tuple] = []

    async def submit_update(host, ids, by, label, *, project=None) -> int:
        submitted.append((host, ids, by, label, project))
        return 78

    monkeypatch.setattr(admin.app.state.dispatcher, "submit_update", submit_update)
    page = (await admin.get(f"/containers?host={host_id}&stack=app")).text
    assert "Update stack app" in page and "1 of its containers has a newer image." in page
    assert "Update stack" not in (await admin.get(f"/containers?host={host_id}")).text
    form = {"host": str(host_id), "stack": "app"}
    assert (await admin.post("/containers/update-stack", form, csrf=False)).status_code == 403
    assert (
        await admin.post("/containers/update-stack", form | {"stack": "nope"})
    ).status_code == 404
    done = await admin.post("/containers/update-stack", form)
    assert done.status_code == 303 and done.headers["location"] == "/runs/78"
    assert submitted == [(host_id, [], "admin", "stack app", "app")]
    assert admin.sql("SELECT target, outcome FROM audit_events WHERE action = 'stack.update'") == [
        ("stack:app", "success")
    ]


def test_containers_that_share_a_network_are_made_again_together() -> None:
    vpn, client, other = "1" * 64, "2" * 64, "3" * 64
    joined = {"NetworkMode": f"container:{vpn}", "Binds": []}
    api = Api(
        {
            vpn: inspect(vpn),
            client: inspect(client, image=f"x@{OLD}", HostConfig=joined),
            other: inspect(other, HostConfig={"NetworkMode": f"container:{vpn}", "Binds": []}),
        }
    )
    # In a stack: the pinned client follows its VPN, by name (the new one keeps it).
    planned = plan_update(api, 1, [vpn, client, other], frozenset(), "1.47", stack=True)
    assert planned.plan is not None
    assert [s.name for s in planned.plan.containers] == ["c1111", "c2222", "c3333"]
    assert planned.plan.containers[1].body["HostConfig"]["NetworkMode"] == "container:c1111"
    assert "c2222: made again with its own image, since it uses c1111." in planned.notes
    # Alone: the others join the VPN's network, so it is refused.
    with pytest.raises(UpdateError, match="uses the network of c1111: update their stack instead"):
        plan_update(api, 1, [vpn], frozenset(), "1.47")


def test_a_member_made_again_whose_tag_moved_on_the_host_is_a_change() -> None:
    vpn, client = "1" * 64, "2" * 64
    newer = {"Id": "sha256:" + "9" * 64, "RepoDigests": [f"private.example/app@{NEW}"]}

    class Pulled(Api):
        local = newer

        def inspect_image(self, ref: str) -> dict[str, Any]:
            if ref == "private.example/app:1":
                if not self.local:
                    raise docker.errors.NotFound("gone")
                return self.local
            return {"RepoDigests": [f"nginx@{OLD}"], "Config": {"Cmd": ["nginx"]}}

        def _get(self, url: str, timeout: float) -> str:
            if "private.example" in url:
                raise docker.errors.APIError("x", response=type("R", (), {"status_code": 401})())
            return url

    joined = {"NetworkMode": f"container:{vpn}", "Binds": []}
    app = inspect(client, image="private.example/app:1", HostConfig=joined)
    api = Pulled({vpn: inspect(vpn), client: app})
    planned = plan_update(api, 1, [vpn, client], frozenset(), "1.47", stack=True)
    assert planned.plan is not None and len(planned.plan.images) == 1, "nothing pulled for it"
    assert [(c.name, c.new) for c in planned.changes] == [("c1111", NEW), ("c2222", NEW)]
    body = planned.plan.containers[1].body
    assert body["Image"] == "private.example/app:1" and "Cmd" not in body, "the old default"
    assert not any("Left alone" in note for note in planned.notes)
    api.local = {}
    with pytest.raises(UpdateError, match="is no longer on the host"):
        plan_update(api, 1, [vpn, client], frozenset(), "1.47", stack=True)


def test_a_stack_leaves_alone_what_cannot_be_updated() -> None:
    mine, web = "4" * 64, "5" * 64
    api = Api({mine: inspect(mine), web: inspect(web)})
    planned = plan_update(api, 1, [mine, web], frozenset({mine}), "1.47", stack=True)
    assert [s.name for s in planned.plan.containers] == ["c5555"]
    assert (
        planned.notes[0] == "c4444: drydock does not update itself or its own project. Left alone."
    )


def test_a_stack_names_the_members_whose_registry_could_not_be_asked() -> None:
    web = "5" * 64
    api = Api({web: inspect(web)}, latest="fail")
    planned = plan_update(api, 1, [web], frozenset(), "1.47", stack=True)
    assert planned.plan is None and planned.unchecked == ("c5555",)
    assert planned.notes == ("c5555: The registry lookup failed. Left alone.",)
    assert "could not be asked about c5555, so it was not updated" in unchecked_error(
        planned.unchecked
    )
    assert plan_update(Api({web: inspect(web)}), 1, [web], frozenset(), "1.47").unchecked == ()
    # A refusal that stays (a private image): a note as before, the run does not fail.
    denied = plan_update(
        Api({web: inspect(web)}, "denied"), 1, [web], frozenset(), "1.47", stack=True
    )
    assert denied.unchecked == () and "refused the lookup" in denied.notes[0]


def test_containers_that_remove_themselves_are_never_updated() -> None:
    gone = "9" * 64
    api = Api({gone: inspect(gone, HostConfig={"AutoRemove": True, "Binds": []})})
    with pytest.raises(UpdateError, match=r"removes itself when stopped \(--rm\)"):
        plan_update(api, 1, [gone], frozenset(), "1.47")
    planned = plan_update(api, 1, [gone], frozenset(), "1.47", stack=True)
    assert planned.plan is None and "Left alone" in planned.notes[0]


def test_a_long_stop_grace_and_a_slow_healthcheck_are_honoured() -> None:
    slow = "8" * 64
    api = Api({slow: inspect(slow, Config={"Image": "nginx:1.27", "StopTimeout": 900})})
    # inventory.stop_timeout: what backups and restores give it, at most 600 s.
    (original,) = plan_update(api, 1, [slow], frozenset(), "1.47").plan.originals
    assert original.stop_timeout == 600, "capped like backups, never 10"
    check = {
        "Config": {
            "Healthcheck": {
                "Test": ["CMD", "true"],
                "StartPeriod": 300 * 10**9,
                "Interval": 10 * 10**9,
                "Timeout": 5 * 10**9,
                "Retries": 3,
            }
        }
    }
    assert update_apply.own_health_wait(check) == 300 + 4 * 15
    assert update_apply.own_health_wait({"Config": {"Healthcheck": {"Test": ["CMD"]}}}) == 240
    huge = {"Config": {"Healthcheck": {"StartPeriod": 10**13}}}
    assert update_apply.own_health_wait(huge) == update_apply.MAX_HEALTH_WAIT


def test_a_stack_update_refuses_to_strand_another_stacks_container() -> None:
    vpn, client = "1" * 64, "2" * 64
    api = Api(
        {
            vpn: inspect(vpn),
            client: inspect(client, HostConfig={"NetworkMode": f"container:{vpn}", "Binds": []}),
        }
    )
    with pytest.raises(UpdateError, match="c2222 uses the network of c1111: update it with them"):
        plan_update(api, 1, [vpn], frozenset(), "1.47", stack=True)


async def test_starting_a_stack_update_does_not_wait_on_its_own_request(
    admin: Browser, monkeypatch
) -> None:
    # The real dispatcher writes the run in its own session: the request's session must not
    # hold the write lock meanwhile (reading auth.user after a rollback took it back).
    _, host_id = await a_host_with_containers(admin, monkeypatch)
    done = await admin.post("/containers/update-stack", {"host": str(host_id), "stack": "app"})
    assert done.status_code == 303 and done.headers["location"].startswith("/runs/")
    await admin.app.state.dispatcher.wait(int(done.headers["location"].rsplit("/", 1)[1]))


def test_every_stack_is_named_once_and_drydocks_own_is_left_out() -> None:
    class Listing:
        def containers(self, all: bool, filters: dict[str, str]) -> list[dict[str, Any]]:
            assert all and filters == {"label": "com.docker.compose.project"}
            project = "com.docker.compose.project"
            return [
                {"Id": "1", "Labels": {project: "web"}},
                {"Id": "2", "Labels": {project: "db"}},
                {"Id": "3", "Labels": {project: "web"}},
                {"Id": "4", "Labels": {project: "drydock"}},
                # No members: a leftover of compose run, and an image's own label.
                {"Id": "5", "Labels": {project: "ran", "com.docker.compose.oneoff": "True"}},
                {"Id": "6", "Labels": {project: "built"}, "ImageID": "sha256:b"},
            ]

        def inspect_image(self, image_id: str) -> dict[str, Any]:
            return {"Config": {"Labels": {"com.docker.compose.project": "built"}}}

    assert update_apply.stack_names(Listing(), frozenset({"4"})) == ["db", "web"]


def test_versions_come_from_the_image_labels() -> None:
    label = versions.VERSION_LABEL

    class Labelled(Api):
        def inspect_image(self, image_id: str) -> dict[str, Any]:
            version = "1.27.3" if image_id == f"nginx@{NEW}" else "1.27.2"
            return {"RepoDigests": [f"nginx@{OLD}"], "Config": {"Labels": {label: version}}}

    api = Labelled({WEB: inspect(WEB)})
    (change,) = plan_update(api, 3, [WEB], frozenset(), "1.47").changes
    assert (change.old_version, change.new_version) == ("1.27.2", "")
    (after,) = update_apply.versions_after(api, [change])
    assert after.new_version == "1.27.3"

    class Broken(Api):
        def inspect_image(self, image_id: str) -> dict[str, Any]:
            raise docker.errors.APIError("down")

    (after,) = update_apply.versions_after(Broken({}), [change])
    assert after.new_version == "", "a label it cannot read never fails the update"

    newest = plan_update(Labelled({WEB: inspect(WEB)}, latest=OLD), 3, [WEB], frozenset(), "1.47")
    assert newest.plan is None and newest.changes == ()
    (kept,) = newest.current
    assert (kept.name, kept.old_version, kept.new_version) == ("caaaa", "1.27.2", "1.27.2")
