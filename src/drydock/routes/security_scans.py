"""The security page: what Trivy and Grype found in the images the hosts' containers and
stacks use (drydock/scans.py), read from the database, worst first. Every role sees it;
operators ask for a scan of a host, or of one image, at once (each at most every
MANUAL_EVERY). How often drydock scans by itself is on the settings page.
"""

import json
from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from drydock import audit
from drydock.db import get_db
from drydock.models import Host, ImageScan, Installation
from drydock.routes import containers as container_routes
from drydock.routes.auth import client_ip
from drydock.scans import MANUAL_EVERY, SEVERITIES, loads
from drydock.security.rbac import Role, require_role
from drydock.security.sessions import Auth
from drydock.templating import is_htmx, render, see_other

router = APIRouter()

Viewer = Annotated[Auth, Depends(require_role(Role.viewer))]
Operator = Annotated[Auth, Depends(require_role(Role.operator))]


@dataclass(frozen=True)
class Row:
    scan: ImageScan
    host: Host
    counts: dict[str, int]
    fixable: int
    containers: list[dict[str, Any]]


def row(scan: ImageScan, host: Host) -> Row:
    """From the stored summary: the findings themselves are read only for one image."""
    try:
        stored = json.loads(scan.summary or "{}")
    except ValueError:
        stored = {}
    stored = stored if isinstance(stored, dict) else {}

    def number(key: str) -> int:
        value = stored.get(key)
        return value if isinstance(value, int) else 0

    containers = [c for c in loads(scan.containers) if isinstance(c, dict)]
    return Row(scan, host, {s: number(s) for s in SEVERITIES}, number("fixable"), containers)


def worst_first(r: Row) -> tuple[Any, ...]:
    return (
        r.scan.scanned_at is None,
        *(-r.counts[s] for s in SEVERITIES),
        r.scan.image,
        r.host.name,
    )


def page(
    request: Request,
    auth: Auth,
    db: Session,
    host: str,
    number: int = 1,
    notice: tuple[str, bool] | None = None,
) -> Response:
    hosts = list(db.scalars(select(Host).order_by(Host.name)))
    chosen = container_routes.pick_host(hosts, host)
    shown = {h.id: h for h in container_routes.shown_hosts(hosts, chosen)}
    scans = db.scalars(select(ImageScan).where(ImageScan.host_id.in_(list(shown))))
    rows = sorted((row(s, shown[s.host_id]) for s in scans), key=worst_first)
    total = dict.fromkeys(SEVERITIES, 0)
    for r in rows:
        for s in SEVERITIES:
            total[s] += r.counts[s]
    rows_shown, number, pages = container_routes.paginate(rows, number)
    scanner = request.app.state.scans
    host_value = str(chosen.id) if chosen is not None else ""
    return render(
        request,
        "security/index.html",
        auth=auth,
        hosts=hosts,
        chosen=chosen,
        host_value=host_value,
        rows=rows_shown,
        count=len(rows),
        total=total,
        severities=SEVERITIES,
        hours=db.scalar(select(Installation.security_scan_hours)),
        scanner=scanner,
        asked=chosen is not None and scanner.asked(chosen.id),
        manual_minutes=MANUAL_EVERY // 60,
        page=number,
        pages=pages,
        page_url=f"/security?{urlencode({'host': host_value, 'page': ''})}",
        notice=notice,
    )


@router.get("/security")
def security(
    request: Request,
    auth: Viewer,
    db: Session = Depends(get_db),
    host: str = "",
    number: Annotated[str, Query(alias="page")] = "1",
) -> Response:
    return page(request, auth, db, host, container_routes.page_number(number))


@router.get("/security/{scan_id}")
def findings(
    request: Request, auth: Viewer, scan_id: int, db: Session = Depends(get_db)
) -> Response:
    scan = db.get(ImageScan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404)
    host = db.get(Host, scan.host_id)
    if host is None:  # deleted between the two reads
        raise HTTPException(status_code=404)
    shown = row(scan, host)
    return render(
        request,
        "security/detail.html",
        auth=auth,
        row=shown,
        findings=[f for f in loads(scan.findings) if isinstance(f, dict)],
        severities=SEVERITIES,
    )


def told(name: str, result: int) -> str:
    """What scan_now's result means, for the notice."""
    if result == 0:
        return f"{name}: scan asked for."
    if result < 0:
        return f"{name}: a scan is asked for already."
    minutes = -(-result // 60)
    return (
        f"{name}: scanned on request at most every {MANUAL_EVERY // 60} minutes; "
        f"ask again in {minutes} minute{'' if minutes == 1 else 's'}."
    )


@router.post("/security/scan")
def scan(
    request: Request,
    auth: Operator,
    host: Annotated[str, Form()],
    scan_id: Annotated[str, Form()] = "",
    number: Annotated[str, Form(alias="page")] = "1",
    db: Session = Depends(get_db),
) -> Response:
    """Asks for a scan of the host, or of every enabled host for "all": every image it
    uses, whenever it was last scanned; or, with scan_id, of that one image. The page
    stays on host. Each host or image at most every MANUAL_EVERY; audited per ask."""
    hosts = list(db.scalars(select(Host).order_by(Host.name)))
    chosen = container_routes.pick_host(hosts, host)
    if chosen is None and host != "all":
        raise HTTPException(status_code=404)
    scanner = request.app.state.scans
    lines = []
    asked = False
    targets: list[tuple[Host, ImageScan | None]] = []
    if scan_id:
        valid = scan_id.isascii() and scan_id.isdigit() and len(scan_id) < 10
        image = db.get(ImageScan, int(scan_id)) if valid else None
        image_host = next((h for h in hosts if image is not None and h.id == image.host_id), None)
        if image is None or image_host is None:
            raise HTTPException(status_code=404)
        targets.append((image_host, image))
    else:
        targets += [(h, None) for h in container_routes.shown_hosts(hosts, chosen)]
    for h, image in targets:
        name = h.name if image is None else f"{image.image or image.image_id[7:19]} on {h.name}"
        if not h.enabled:
            lines.append(f"{h.name}: the host is disabled.")
            continue
        result = scanner.scan_now(h.id, None if image is None else image.id)
        asked = asked or result <= 0  # asked already: its results still come
        details: dict[str, Any] = {"host": h.name, "asked_already": result < 0}
        if image is not None:
            details["image"] = image.image or image.image_id
        if result > 0:
            details["wait_seconds"] = result
        audit.record(
            db,
            actor=auth.user.username,
            action="security.scan",
            target=f"host:{h.id}",
            ip=client_ip(request),
            details=details,
        )
        lines.append(told(name, result))
    db.commit()
    at = container_routes.page_number(number)
    url = "/security" if chosen is None else f"/security?host={chosen.id}"
    if at > 1:
        url += f"{'&' if chosen else '?'}page={at}"
    if not is_htmx(request):
        return see_other(request, url)
    text = " ".join(lines) or "No enabled host to scan."
    if asked:
        text += " Results appear here as each image is scanned."
    notice = (text, asked)
    host_value = "all" if chosen is None else str(chosen.id)
    response = page(request, auth, db, host_value, at, notice=notice)
    response.headers["HX-Replace-Url"] = url
    return response
