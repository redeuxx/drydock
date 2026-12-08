"""The settings page and the update checker's and the scanner's intervals."""

import base64

import pytest

from drydock.updates.check import CHECK_EVERY
from tests.conftest import Browser, add_user

pytestmark = pytest.mark.anyio


async def test_admins_set_how_often_updates_are_checked(admin: Browser) -> None:
    checker = admin.app.state.updates
    page = (await admin.get("/settings")).text
    assert '<option value="6" selected>Every 6 hours</option>' in page
    checker._load_hosts()
    assert checker._every == CHECK_EVERY

    done = await admin.post("/settings", {"update_check_hours": "0"})
    assert done.status_code == 303 and done.headers["location"] == "/settings"
    assert admin.sql("SELECT update_check_hours FROM installation") == [(0,)]
    assert admin.sql("SELECT details FROM audit_events WHERE action = 'settings.update'") == [
        (
            '{"scan_was": 24, "security_scan_hours": 24, "security_target_id": null, '
            '"security_target_was": null, "update_check_hours": 0, "was": 6}',
        )
    ]
    checker._load_hosts()
    assert checker._every == 0, "read at the next loop: never by itself"

    for wrong in ("5", "-1", "x", ""):
        refused = await admin.post("/settings", {"update_check_hours": wrong})
        assert refused.status_code == 422 and "Choose one of the intervals." in refused.text
        assert "Settings not saved." in refused.text and "data-toast-close" in refused.text
    assert admin.sql("SELECT update_check_hours FROM installation") == [(0,)]

    # htmx gets the page back, with a toast that says so; a plain GET shows none.
    htmx = {"HX-Request": "true"}
    saved = await admin.post("/settings", {"update_check_hours": "1"}, headers=htmx)
    assert saved.status_code == 200 and 'data-toast="auto"' in saved.text
    assert "HX-Redirect" not in saved.headers
    assert "Settings saved." in saved.text
    assert '<option value="1" selected>Every hour</option>' in saved.text
    assert "Settings saved." not in (await admin.get("/settings")).text
    await admin.post("/settings", {"update_check_hours": "0"})

    # The scan interval, in the same form.
    assert '<option value="24" selected>Every day</option>' in (await admin.get("/settings")).text
    done = await admin.post("/settings", {"update_check_hours": "0", "security_scan_hours": "168"})
    assert done.status_code == 303
    assert admin.sql("SELECT security_scan_hours FROM installation") == [(168,)]
    for wrong in ("5", "-1", "x", "²"):
        refused = await admin.post(
            "/settings", {"update_check_hours": "0", "security_scan_hours": wrong}
        )
        assert refused.status_code == 422
    assert admin.sql("SELECT security_scan_hours FROM installation") == [(168,)]

    # The target told about new vulnerabilities: an existing one, or the bell only. A form
    # without the field keeps it.
    target = admin.sql(
        "INSERT INTO notification_targets (name, kind, url_enc, enabled, created_at)"
        " VALUES ('ops', 'url', 'x', 1, '2026-12-08') RETURNING id"
    )[0][0]
    assert "Only in drydock's notifications" in (await admin.get("/settings")).text
    for wrong in (str(target + 1), "x", "1e3"):
        refused = await admin.post(
            "/settings", {"update_check_hours": "0", "security_target_id": wrong}
        )
        assert refused.status_code == 422 and "existing notification target" in refused.text
    await admin.post("/settings", {"update_check_hours": "0", "security_target_id": str(target)})
    assert admin.sql("SELECT security_target_id FROM installation") == [(target,)]
    assert f'<option value="{target}" selected>ops</option>' in (await admin.get("/settings")).text
    await admin.post("/settings", {"update_check_hours": "0"})
    assert admin.sql("SELECT security_target_id FROM installation") == [(target,)]
    await admin.post("/settings", {"update_check_hours": "0", "security_target_id": "none"})
    assert admin.sql("SELECT security_target_id FROM installation") == [(None,)]

    await add_user(admin, "runner", "operator")
    await admin.login("runner")
    assert (await admin.get("/settings")).status_code == 403
    assert (await admin.post("/settings", {"update_check_hours": "1"})).status_code == 403
    assert 'href="/settings"' not in (await admin.get("/")).text


async def test_a_superadmin_reveals_the_secret_key_with_a_recent_password(
    admin: Browser,
) -> None:
    key = base64.urlsafe_b64encode(admin.settings.secret_keys[0]).decode()
    page = (await admin.get("/settings")).text
    assert 'action="/settings/secret-key"' in page and key not in page

    admin.sql("UPDATE sessions SET reauth_at = NULL")
    stale = await admin.post("/settings/secret-key")
    assert stale.status_code == 403 and "Re-enter your password" in stale.text
    assert key not in stale.text

    await admin.login("admin")
    shown = await admin.post("/settings/secret-key")
    assert shown.status_code == 200 and key in shown.text
    assert admin.sql(
        "SELECT actor, details FROM audit_events WHERE action = 'settings.secret_key_reveal'"
    ) == [("admin", '{"count": 1}')]

    await add_user(admin, "boss", "admin")
    await admin.login("boss")
    assert "secret-key" not in (await admin.get("/settings")).text
    assert (await admin.post("/settings/secret-key")).status_code == 403
