import json
import sqlite3
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from drydock.db import make_engine
from drydock.models import utcnow
from tests.conftest import PASSWORD, Browser, add_user, sqlite_ts
from tests.test_restore_schema import alembic_to

pytestmark = pytest.mark.anyio


def expire_reauth(browser: Browser) -> None:
    browser.sql("UPDATE sessions SET reauth_at = ?", (sqlite_ts(utcnow() - timedelta(minutes=11)),))


def last_audit(browser: Browser, action: str) -> tuple:
    return browser.sql(
        "SELECT actor, target, outcome, details FROM audit_events WHERE action = ? "
        "ORDER BY id DESC LIMIT 1",
        (action,),
    )[0]


async def test_role_change_requires_recent_auth(admin: Browser) -> None:
    bob = await add_user(admin, "bob", "viewer")
    expire_reauth(admin)
    response = await admin.post(
        f"/users/{bob}/role",
        {"role": "admin"},
        headers={"Referer": f"https://drydock.test/users/{bob}"},
    )
    assert response.status_code == 403
    assert 'action="/reauth"' in response.text
    assert f'name="next" value="/users/{bob}"' in response.text
    assert admin.sql("SELECT role FROM users WHERE id = ?", (bob,)) == [(10,)]

    response = await admin.post("/reauth", {"password": "wrong password!!", "next": "/users"})
    assert response.status_code == 422
    response = await admin.post("/reauth", {"password": PASSWORD, "next": "//evil.example/x"})
    assert response.status_code == 303
    assert response.headers["location"] == "/"
    response = await admin.post(f"/users/{bob}/role", {"role": "admin"})
    assert response.status_code == 303
    assert admin.sql("SELECT role FROM users WHERE id = ?", (bob,)) == [(30,)]
    actor, target, outcome, details = last_audit(admin, "user.role")
    assert (actor, target, outcome) == ("admin", f"user:{bob}", "success")
    assert json.loads(details) == {"username": "bob", "from": "viewer", "to": "admin"}


async def test_user_creation_requires_recent_auth(admin: Browser) -> None:
    expire_reauth(admin)
    response = await admin.post(
        "/users", {"username": "eve", "password": PASSWORD, "role": "superadmin"}
    )
    assert response.status_code == 403
    assert admin.sql("SELECT COUNT(*) FROM users") == [(1,)]


UNFINISHED = "Your previous action was not completed"


async def test_reauth_after_a_refused_action_says_it_was_not_completed(admin: Browser) -> None:
    bob = await add_user(admin, "bob", "viewer")
    expire_reauth(admin)
    refused = await admin.post(
        f"/users/{bob}/role",
        {"role": "admin"},
        headers={"Referer": f"https://drydock.test/users/{bob}?tab=role"},
    )
    assert refused.status_code == 403
    assert 'name="interrupted" value="1"' in refused.text
    assert f'name="next" value="/users/{bob}?tab=role"' in refused.text
    assert admin.sql("SELECT role FROM users WHERE id = ?", (bob,)) == [(10,)]

    wrong = await admin.post(
        "/reauth",
        {"password": "wrong password!!", "next": f"/users/{bob}?tab=role", "interrupted": "1"},
    )
    assert wrong.status_code == 422
    assert 'name="interrupted" value="1"' in wrong.text

    done = await admin.post(
        "/reauth",
        {"password": PASSWORD, "next": f"/users/{bob}?tab=role", "interrupted": "1"},
        headers={"HX-Request": "true"},
    )
    assert done.status_code == 204
    assert done.headers["HX-Redirect"] == f"/users/{bob}?tab=role&unfinished=1"
    page = await admin.get(done.headers["HX-Redirect"])
    assert UNFINISHED in page.text
    assert admin.sql("SELECT role FROM users WHERE id = ?", (bob,)) == [(10,)]


async def test_reauth_notice_appears_on_the_containers_page_too(admin: Browser) -> None:
    expire_reauth(admin)
    refused = await admin.post(
        "/containers/actions",
        {"host": "1", "action": f"remove:{'a' * 64}"},
        headers={"Referer": "https://drydock.test/containers?host=1&status=unhealthy"},
    )
    assert refused.status_code == 403
    assert 'name="next" value="/containers?host=1&amp;status=unhealthy"' in refused.text

    done = await admin.post(
        "/reauth",
        {
            "password": PASSWORD,
            "next": "/containers?host=1&status=unhealthy",
            "interrupted": "1",
        },
    )
    assert done.status_code == 303
    assert done.headers["location"] == "/containers?host=1&status=unhealthy&unfinished=1"
    page = await admin.get(done.headers["location"])
    assert UNFINISHED in page.text
    assert not admin.sql("SELECT 1 FROM audit_events WHERE action = 'container.remove'")


async def test_reauth_before_a_form_does_not_claim_an_action_was_skipped(admin: Browser) -> None:
    expire_reauth(admin)
    asked = await admin.get("/hosts/new?kind=ssh")
    assert asked.status_code == 303
    form = await admin.get(asked.headers["location"])
    assert 'name="interrupted"' not in form.text

    done = await admin.post("/reauth", {"password": PASSWORD, "next": "/hosts/new?kind=ssh"})
    assert done.status_code == 303
    assert done.headers["location"] == "/hosts/new?kind=ssh"
    page = await admin.get("/hosts/new?kind=ssh")
    assert UNFINISHED not in page.text


@pytest.mark.parametrize(
    "path", ["/users/new", "/hooks/new", "/notifications/new", "/storage/new?type=sftp"]
)
async def test_forms_that_need_the_password_ask_before_they_are_filled(
    admin: Browser, path: str
) -> None:
    expire_reauth(admin)
    asked = await admin.get(path)
    assert asked.status_code == 303
    location = urlsplit(asked.headers["location"])
    assert location.path == "/reauth" and parse_qs(location.query) == {"next": [path]}
    done = await admin.post("/reauth", {"password": PASSWORD, "next": path})
    assert done.headers["location"] == path
    assert (await admin.get(path)).status_code == 200


async def test_local_storage_is_added_without_the_password(admin: Browser) -> None:
    expire_reauth(admin)
    assert (await admin.get("/storage/new")).status_code == 200


async def test_last_superadmin_is_protected(admin: Browser) -> None:
    for path, data in (
        ("/users/1/role", {"role": "admin"}),
        ("/users/1/disabled", {"disabled": "1"}),
        ("/users/1/delete", {}),
    ):
        response = await admin.post(path, data)
        assert response.status_code == 409, path
        assert "last active superadmin" in response.text
    assert admin.sql("SELECT role, disabled FROM users WHERE id = 1") == [(40, 0)]
    assert last_audit(admin, "user.role")[2] == "denied"

    # A disabled superadmin does not count as a second one.
    other = await add_user(admin, "root2", "superadmin")
    await admin.post(f"/users/{other}/disabled", {"disabled": "1"})
    assert (await admin.post("/users/1/role", {"role": "viewer"})).status_code == 409

    await admin.post(f"/users/{other}/disabled", {"disabled": "0"})
    response = await admin.post("/users/1/role", {"role": "viewer"})
    assert response.status_code == 303
    # Demoting yourself revokes your sessions.
    assert (await admin.get("/")).status_code == 303


async def test_role_change_disable_and_reset_revoke_sessions(admin: Browser) -> None:
    bob = await add_user(admin, "bob", "operator")
    now = sqlite_ts(utcnow())
    for path, data in (
        (f"/users/{bob}/role", {"role": "viewer"}),
        (f"/users/{bob}/disabled", {"disabled": "1"}),
        (f"/users/{bob}/password", {"password": "another long password"}),
        (f"/users/{bob}/sessions/revoke", {}),
    ):
        admin.sql("UPDATE users SET disabled = 0 WHERE id = ?", (bob,))
        admin.sql(
            "INSERT INTO sessions (token_sha256, user_id, csrf_token, created_at, last_seen_at,"
            " expires_at) VALUES (?, ?, 'x', ?, ?, ?)",
            (f"{len(path):064d}", bob, now, now, sqlite_ts(utcnow() + timedelta(hours=1))),
        )
        response = await admin.post(path, data)
        assert response.status_code == 303, path
        assert admin.sql("SELECT COUNT(*) FROM sessions WHERE user_id = ?", (bob,)) == [(0,)]
    actions = {r[0] for r in admin.sql("SELECT action FROM audit_events")}
    assert {
        "user.create",
        "user.role",
        "user.disable",
        "user.password_reset",
        "user.sessions_revoke",
    } <= actions


async def test_user_audit_events_name_the_user(admin: Browser) -> None:
    """An ID can be used again after a delete, so the target alone does not say who it was."""
    bob = await add_user(admin, "bob", "viewer")
    for path, data, action in (
        ("disabled", {"disabled": "1"}, "user.disable"),
        ("disabled", {"disabled": "0"}, "user.enable"),
        ("password", {"password": "another long password"}, "user.password_reset"),
        ("sessions/revoke", {}, "user.sessions_revoke"),
    ):
        assert (await admin.post(f"/users/{bob}/{path}", data)).status_code == 303, path
        assert json.loads(last_audit(admin, action)[3]) == {"username": "bob"}, action
    assert (await admin.post("/users/1/role", {"role": "viewer"})).status_code == 409
    denied = json.loads(last_audit(admin, "user.role")[3])
    assert denied == {"username": "admin", "reason": "last superadmin"}


async def test_the_list_shows_when_each_user_was_last_active(admin: Browser) -> None:
    def last_active() -> str:
        return admin.sql("SELECT last_active_at FROM users WHERE username = 'admin'")[0][0]

    for name, age in (("bob", timedelta(hours=3, minutes=5)), ("eve", timedelta(days=2, hours=1))):
        await add_user(admin, name, "viewer")
        admin.sql(
            "UPDATE users SET last_active_at = ? WHERE username = ?",
            (sqlite_ts(utcnow() - age), name),
        )
    await add_user(admin, "new", "viewer")
    earlier = sqlite_ts(utcnow() - timedelta(hours=5))
    admin.sql("UPDATE users SET last_active_at = ? WHERE username = 'admin'", (earlier,))
    # A background poll is not the user being active.
    await admin.get("/users", headers={"X-Drydock-Poll": "1"})
    assert last_active() == earlier
    page = (await admin.get("/users")).text
    assert last_active() > earlier
    for text in ("in the past hour", "3 hours ago", "2 days ago", "never"):
        assert page.count(f">{text}</td>") == 1, text
    # Logging out deletes the session, not this.
    seen = last_active()
    await admin.post("/logout")
    assert admin.sql("SELECT COUNT(*) FROM sessions") == [(0,)] and last_active() >= seen


def test_the_migration_fills_last_active_from_sessions_and_logins(tmp_path: Path) -> None:
    path = tmp_path / "drydock.db"
    engine = make_engine(path)
    try:
        alembic_to(engine, "0025")
        with closing(sqlite3.connect(path)) as conn, conn:
            for i, name in enumerate(("session", "Login", "renewed", "never"), 1):
                conn.execute(
                    "INSERT INTO users (id, username, password_hash, role, disabled, created_at)"
                    " VALUES (?, ?, 'x', 10, 0, '2026-12-10 00:00:00.000000')",
                    (i, name),
                )
            conn.execute(
                "INSERT INTO sessions (token_sha256, user_id, csrf_token, created_at,"
                " last_seen_at, expires_at) VALUES ('t', 1, 'x', '2026-12-20 08:00:00.000000',"
                " '2026-12-20 09:00:00.000000', '2026-12-20 20:00:00.000000')"
            )
            for actor, ts, outcome in (
                ("session", "2026-12-20 08:00:00.000000", "success"),
                ("login", "2026-12-15 08:00:00.000000", "success"),
                ("login", "2026-12-16 08:00:00.000000", "failure"),
                ("renewed", "2026-12-01 08:00:00.000000", "success"),  # an older account's
            ):
                conn.execute(
                    "INSERT INTO audit_events (ts, actor, action, outcome, details)"
                    " VALUES (?, ?, 'auth.login', ?, '{}')",
                    (ts, actor, outcome),
                )
        alembic_to(engine, "head")
        with closing(sqlite3.connect(path)) as conn:
            assert dict(conn.execute("SELECT username, last_active_at FROM users")) == {
                "session": "2026-12-20 09:00:00.000000",
                "Login": "2026-12-15 08:00:00.000000",
                "renewed": None,
                "never": None,
            }
        alembic_to(engine, "0025", down=True)
        with closing(sqlite3.connect(path)) as conn:
            assert "last_active_at" not in [r[1] for r in conn.execute("PRAGMA table_info(users)")]
    finally:
        engine.dispose()


async def test_delete_user(admin: Browser) -> None:
    bob = await add_user(admin, "bob", "viewer")
    response = await admin.post(f"/users/{bob}/delete")
    assert response.status_code == 303
    assert admin.sql("SELECT COUNT(*) FROM users WHERE id = ?", (bob,)) == [(0,)]
    assert last_audit(admin, "user.delete")[1] == f"user:{bob}"


async def test_usernames_are_case_insensitive_unique(admin: Browser) -> None:
    response = await admin.post(
        "/users", {"username": "ADMIN", "password": PASSWORD, "role": "viewer"}
    )
    assert response.status_code == 422
    assert "taken" in response.text
    await add_user(admin, "Carol", "viewer")
    admin.client.cookies.clear()
    assert (await admin.login("carol")).status_code == 303


async def test_invalid_input_is_rejected(admin: Browser) -> None:
    assert (
        await admin.post("/users", {"username": "x", "password": PASSWORD, "role": "root"})
    ).status_code == 422
    assert (await admin.post("/users/1/disabled", {"disabled": "maybe"})).status_code == 422
    assert (await admin.get("/users/999")).status_code == 404
    assert (await admin.get("/users/abc")).status_code == 422
    response = await admin.post("/users/1/role", {"role": "superadmin"})
    assert response.status_code == 303


async def test_hosts_section_collapse_preference(admin: Browser) -> None:
    assert '<details class="mb-4" open>' in (await admin.get("/")).text
    saved = await admin.post("/account/preferences", {"hosts_collapsed": "1"})
    assert saved.status_code == 303
    assert '<details class="mb-4">' in (await admin.get("/")).text
    await admin.post("/account/preferences", {})
    assert '<details class="mb-4" open>' in (await admin.get("/")).text


async def test_usernames_render_escaped(admin: Browser) -> None:
    evil = "<script>alert(1)</script>"
    user_id = await add_user(admin, evil, "viewer")
    for path in ("/users", f"/users/{user_id}", "/audit"):
        body = (await admin.get(path)).text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body, path
        assert evil not in body, path
    await admin.login(evil)
    body = (await admin.get("/account")).text
    assert evil not in body
    assert "&lt;script&gt;" in body
