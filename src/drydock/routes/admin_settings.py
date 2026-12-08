"""The settings page: settings of the whole installation, on its single row. Admins only;
every change is audited.

A superadmin reveals the secret key here, with the password from the last 10 minutes (as
a job's passphrase): it decrypts and verifies every archive, so another drydock started
with it restores them. Each reveal is audited; no GET request ever returns it.
"""

import base64
import re
from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from drydock import audit
from drydock.db import get_db
from drydock.models import (
    SECURITY_SCAN_HOURS,
    UPDATE_CHECK_HOURS,
    Installation,
    NotificationTarget,
)
from drydock.routes.auth import FormStr, client_ip
from drydock.security.rbac import Role, require_recent_auth, require_role
from drydock.security.sessions import Auth
from drydock.templating import is_htmx, render, see_other

router = APIRouter()

Admin = Annotated[Auth, Depends(require_role(Role.admin))]
Superadmin = Annotated[Auth, Depends(require_role(Role.superadmin))]


def settings_page(
    request: Request,
    auth: Auth,
    db: Session,
    row: Installation,
    errors: list[str],
    status_code: int = 200,
    secret_keys: list[str] | None = None,
    saved: bool = False,
) -> Response:
    targets = db.execute(
        select(NotificationTarget.id, NotificationTarget.name, NotificationTarget.enabled).order_by(
            NotificationTarget.name
        )
    ).all()
    return render(
        request,
        "settings.html",
        status_code,
        auth=auth,
        hours=row.update_check_hours,
        choices=UPDATE_CHECK_HOURS,
        scan_hours=row.security_scan_hours,
        scan_choices=SECURITY_SCAN_HOURS,
        targets=targets,
        security_target_id=row.security_target_id,
        errors=errors,
        secret_keys=secret_keys,
        saved=saved,
    )


def as_hours(value: str) -> int:
    """A plain ASCII number of hours; -1 for anything else ("²".isdigit() is true)."""
    return int(value) if value.isascii() and value.isdigit() and len(value) < 6 else -1


@router.get("/settings")
def settings(request: Request, auth: Admin, db: Session = Depends(get_db)) -> Response:
    return settings_page(request, auth, db, db.scalars(select(Installation)).one(), [])


@router.post("/settings")
def settings_submit(
    request: Request,
    auth: Admin,
    update_check_hours: FormStr = "",
    security_scan_hours: FormStr = "",
    security_target_id: Annotated[str | None, Form()] = None,
    db: Session = Depends(get_db),
) -> Response:
    """The update checker and the scanner read their intervals at their next loop (at most
    5 minutes). A form without the scan interval or the security target (an older page)
    keeps them (an empty field is no field to FastAPI); "none" is the bell only. The page
    shows the outcome as a toast: htmx gets the page back with it. A plain form that saves
    gets a redirect and no toast."""
    row = db.scalars(select(Installation)).one()
    hours = as_hours(update_check_hours)
    scan_hours = as_hours(security_scan_hours) if security_scan_hours else row.security_scan_hours
    if hours not in UPDATE_CHECK_HOURS or scan_hours not in SECURITY_SCAN_HOURS:
        db.rollback()
        return settings_page(request, auth, db, row, ["Choose one of the intervals."], 422)
    target = row.security_target_id
    if security_target_id == "none":
        target = None
    elif security_target_id is not None:
        found = (
            db.get(NotificationTarget, int(security_target_id))
            if re.fullmatch(r"[0-9]{1,9}", security_target_id)
            else None
        )
        if found is None:
            db.rollback()
            return settings_page(
                request, auth, db, row, ["Choose an existing notification target."], 422
            )
        target = found.id
    before = (row.update_check_hours, row.security_scan_hours, row.security_target_id)
    row.update_check_hours = hours
    row.security_scan_hours = scan_hours
    row.security_target_id = target
    audit.record(
        db,
        actor=auth.user.username,
        action="settings.update",
        target="settings",
        ip=client_ip(request),
        details={
            "update_check_hours": hours,
            "was": before[0],
            "security_scan_hours": scan_hours,
            "scan_was": before[1],
            "security_target_id": target,
            "security_target_was": before[2],
        },
    )
    db.commit()
    if not is_htmx(request):
        return see_other(request, "/settings")
    return settings_page(request, auth, db, row, [], saved=True)


@router.post("/settings/secret-key")
def reveal_secret_key(
    request: Request, auth: Superadmin, db: Session = Depends(get_db)
) -> Response:
    """The secret keys, newest first, as the key file holds them."""
    require_recent_auth(auth)
    keys = [base64.urlsafe_b64encode(k).decode() for k in request.app.state.settings.secret_keys]
    audit.record(
        db,
        actor=auth.user.username,
        action="settings.secret_key_reveal",
        target="settings",
        ip=client_ip(request),
        details={"count": len(keys)},
    )
    db.commit()
    return settings_page(
        request, auth, db, db.scalars(select(Installation)).one(), [], secret_keys=keys
    )
