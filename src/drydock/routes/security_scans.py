"""The security page: what Trivy and Grype found in the images the hosts' containers and
stacks use (drydock/scans.py), read from the database, worst first. Every role sees it;
operators ask for a scan of a host at once. How often drydock scans by itself is on the
settings page.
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
from drydock.scans import SEVERITIES, loads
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


@router.post("/security/scan")
def scan(
    request: Request,
    auth: Operator,
    host: Annotated[str, Form()],
    db: Session = Depends(get_db),
) -> Response:
    """Asks for a scan of the host, or of every enabled host for "all": every image it
    uses, whenever it was last scanned. Audited per host."""
    hosts = list(db.scalars(select(Host).order_by(Host.name)))
    chosen = container_routes.pick_host(hosts, host)
    if chosen is None and host != "all":
        raise HTTPException(status_code=404)
    scanner = request.app.state.scans
    lines = []
    asked = False
    for h in container_routes.shown_hosts(hosts, chosen):
        if not h.enabled:
            lines.append(f"{h.name}: the host is disabled.")
            continue
        fresh = scanner.scan_now(h.id)
        asked = True
        audit.record(
            db,
            actor=auth.user.username,
            action="security.scan",
            target=f"host:{h.id}",
            ip=client_ip(request),
            details={"host": h.name, "asked_already": not fresh},
        )
        lines.append(f"{h.name}: {'scan asked for' if fresh else 'a scan is asked for already'}.")
    db.commit()
    url = "/security" if chosen is None else f"/security?host={chosen.id}"
    if not is_htmx(request):
        return see_other(request, url)
    text = " ".join(lines) or "No enabled host to scan."
    if asked:
        text += " Results appear here as each image is scanned."
    notice = (text, asked)
    response = page(request, auth, db, "all" if chosen is None else str(chosen.id), notice=notice)
    response.headers["HX-Replace-Url"] = url
    return response
