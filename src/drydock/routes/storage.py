"""Storage targets: where archives go.

A local root must resolve inside DRYDOCK_LOCAL_STORAGE_ROOTS and must not overlap
drydock's own directories (storage.local.validate_root). Admins manage local targets.

A remote target (sftp, smb, webdav or drive) makes drydock, through rclone, connect wherever
its settings point, from a container that can reach the unauthenticated Docker socket
proxy. Like notification targets, only a superadmin with a recent password check may create,
change or remove one, and admins see it read-only (they may test it and back up to it). Its
fields are checked against storage.options' allowlist, and its secrets are never rendered.
Transfers go through storage.rclone, for the kinds in its KINDS so far. An sftp host key and
a WebDAV server certificate can be fetched from the server for the editor to compare; only
saving the form trusts them.

Every target's settings are stored encrypted.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Annotated, Any
from urllib.parse import urlencode, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from drydock import audit
from drydock.crypto import CryptoError
from drydock.db import get_db
from drydock.hosts import ssh
from drydock.models import Backup, Job, StorageTarget
from drydock.routes.auth import FormStr, client_ip
from drydock.routes.hosts import scan_now
from drydock.security.rbac import Role, has_recent_auth, require_recent_auth, require_role
from drydock.security.sessions import Auth
from drydock.storage import certs, gdrive_oauth, options
from drydock.storage.base import StorageError
from drydock.storage.local import LocalStorage, validate_root
from drydock.storage.rclone import KINDS as REMOTE_KINDS
from drydock.storage.rclone import MAX_FOLDERS, RcloneBackend
from drydock.storage.rclone_rc import RcloneError, RcloneUnavailable
from drydock.templating import render, see_other

router = APIRouter(prefix="/storage")

Admin = Annotated[Auth, Depends(require_role(Role.admin))]

NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
MAX_PATH = 1024
KINDS = ("local", *options.BACKENDS)
KIND_LABELS = {"local": "Local directory"} | {k: b.label for k, b in options.BACKENDS.items()}
UNREADABLE = "(cannot be decrypted with the configured secret keys)"
REMOTE_LATER = "Transfers to this kind of storage arrive in a later release."


@dataclass
class StorageForm:
    name: str = ""
    path: str = ""
    enabled: bool = True


@dataclass
class RemoteForm:
    """A remote target's form: never a secret, only the names of stored ones."""

    name: str = ""
    enabled: bool = True
    values: dict[str, str] = field(default_factory=dict)  # non-secret options and folder
    stored: frozenset[str] = frozenset()  # secret options that hold a value
    fetched: dict[str, Any] | None = None  # the host key or certificate just fetched
    fetch_error: str | None = None


async def form_items(request: Request) -> list[tuple[str, Any]]:
    """Every submitted field in order, repeats and file fields included, so that
    storage.options can refuse them."""
    return list((await request.form()).multi_items())


FormItems = Annotated[list[tuple[str, Any]], Depends(form_items)]


def last(items: list[tuple[str, Any]], key: str) -> str:
    value = next((v for k, v in reversed(items) if k == key), "")
    return value if isinstance(value, str) else ""


def load_config(request: Request, target: StorageTarget) -> dict[str, Any] | None:
    try:
        config = json.loads(request.app.state.crypto.decrypt(target.config_enc))
    except CryptoError, ValueError:
        return None
    return config if isinstance(config, dict) else None


def location(request: Request, target: StorageTarget) -> str:
    """The local root or the remote location, or a placeholder when it cannot be read."""
    config = load_config(request, target)
    if config is None:
        return UNREADABLE
    if target.kind == "local":
        return str(config.get("path", UNREADABLE))
    return options.location(target.kind, config)


def summary(request: Request, target: StorageTarget) -> dict[str, Any]:
    where = "path" if target.kind == "local" else "location"
    return {
        "name": target.name,
        "kind": target.kind,
        where: location(request, target),
        "enabled": target.enabled,
    }


def require_remote_editor(auth: Auth) -> None:
    """Remote targets are changed by a superadmin with recent auth (see the docstring)."""
    if auth.user.role < Role.superadmin:
        raise HTTPException(status_code=403, detail="Only a superadmin can change remote storage.")
    require_recent_auth(auth)


def help_texts(request: Request) -> dict[str, dict[str, str]]:
    """rclone's help for the allowlisted options, cached. A mismatch with the allowlist
    disables remote forms; while rclone is down they render without help."""
    state = request.app.state
    if getattr(state, "storage_help", None) is None:
        # rclone can take a minute to answer, and every transaction holds the write lock.
        db: Session | None = getattr(request.state, "db", None)
        if db is not None and not (db.new or db.dirty or db.deleted):
            db.commit()
        try:
            state.storage_help = options.help_texts(state.rclone.call("config/providers"))
        except RcloneUnavailable, RcloneError:
            return {}
        except options.OptionsError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from None
    return state.storage_help


def name_errors(db: Session, name: str, storage_id: int | None = None) -> list[str]:
    if not NAME_RE.fullmatch(name):
        return ["Name must be 1 to 64 letters, digits, dots, dashes or underscores."]
    query = select(StorageTarget.id).where(StorageTarget.name == name)
    if storage_id is not None:
        query = query.where(StorageTarget.id != storage_id)
    if db.scalar(query) is not None:
        return ["A storage target with that name exists."]
    return []


def validate_local(request: Request, form: StorageForm) -> tuple[list[str], str | None]:
    """Returns the path errors and, when the path is valid, the resolved root to store."""
    if len(form.path) > MAX_PATH:
        return ["The storage path is too long."], None
    try:
        return [], str(validate_root(form.path, request.app.state.settings))
    except StorageError as exc:
        return [str(exc)], None


def get_target(db: Session, storage_id: int) -> StorageTarget:
    target = db.get(StorageTarget, storage_id)
    if target is None:
        raise HTTPException(status_code=404)
    return target


def remote_form(target: StorageTarget, config: dict[str, Any] | None) -> RemoteForm:
    backend = options.BACKENDS[target.kind]
    stored = dict((config or {}).get("options", {}))
    values = {o.name: stored.get(o.name, o.default) for o in backend.options if not o.secret}
    values["folder"] = str((config or {}).get("folder", ""))
    secrets = frozenset(o.name for o in backend.secrets if stored.get(o.name))
    return RemoteForm(target.name, target.enabled, values, secrets)


def new_page(
    request: Request, auth: Auth, kind: str, status_code: int = 200, **context: Any
) -> Response:
    remote = kind != "local"
    context.setdefault("errors", [])
    context.setdefault("form", RemoteForm() if remote else StorageForm())
    return render(
        request,
        "storage/new.html",
        status_code,
        auth=auth,
        kind=kind,
        kind_labels=KIND_LABELS,
        transfer_kinds=REMOTE_KINDS,
        backend=options.BACKENDS.get(kind),
        helps=help_texts(request).get(kind, {}) if remote else {},
        roots=request.app.state.settings.local_storage_roots,
        **context,
    )


def edit_page(
    request: Request,
    db: Session,
    auth: Auth,
    target: StorageTarget,
    status_code: int = 200,
    **context: Any,
) -> Response:
    remote = target.kind != "local"
    if target.kind == "drive":
        context.setdefault("google", google_status(load_config(request, target)))
        context.setdefault("google_flow", None)
    if remote:
        context.setdefault("form", remote_form(target, load_config(request, target)))
    else:
        context.setdefault(
            "form", StorageForm(target.name, location(request, target), target.enabled)
        )
    context.setdefault("errors", [])
    context.setdefault("test", None)
    context.setdefault("browse", None)
    editor = not remote or auth.user.role >= Role.superadmin
    helps: dict[str, str] = {}
    options_error = None
    if remote and editor:
        try:
            helps = help_texts(request).get(target.kind, {})
        except HTTPException as exc:  # the form is disabled; viewing and removing still work
            options_error = exc.detail
    jobs = db.scalars(select(Job).where(Job.storage_target_id == target.id).order_by(Job.name))
    return render(
        request,
        "storage/edit.html",
        status_code,
        auth=auth,
        target=target,
        kind_labels=KIND_LABELS,
        backend=options.BACKENDS.get(target.kind),
        helps=helps,
        options_error=options_error,
        editor=editor,
        transfers=target.kind in REMOTE_KINDS,
        location=location(request, target),
        jobs=list(jobs),
        roots=request.app.state.settings.local_storage_roots,
        **context,
    )


def store(request: Request, config: dict[str, Any]) -> str:
    return request.app.state.crypto.encrypt(json.dumps(config))


# LIST AND CREATE


@router.get("")
def list_storage(request: Request, auth: Admin, db: Session = Depends(get_db)) -> Response:
    targets = db.scalars(select(StorageTarget).order_by(StorageTarget.name)).all()
    rows = [
        (
            t,
            location(request, t),
            google_status(load_config(request, t)) if t.kind == "drive" else "",
        )
        for t in targets
    ]
    return render(request, "storage/list.html", auth=auth, rows=rows, kind_labels=KIND_LABELS)


@router.get("/new")
def new_storage_form(
    request: Request,
    auth: Admin,
    kind: str = Query(default="local", alias="type", max_length=16),
) -> Response:
    if kind not in KINDS:
        raise HTTPException(status_code=404)
    if kind == "local":
        roots = request.app.state.settings.local_storage_roots
        return new_page(request, auth, kind, form=StorageForm(path=str(roots[0]) if roots else ""))
    if auth.user.role < Role.superadmin:
        raise HTTPException(status_code=403, detail="Only a superadmin can add remote storage.")
    # Ask for the password before the form is filled in, not after (the POST would discard it).
    if not has_recent_auth(auth):
        return see_other(request, "/reauth?" + urlencode({"next": f"/storage/new?type={kind}"}))
    backend = options.BACKENDS[kind]
    values = {o.name: o.default for o in backend.options if not o.secret} | {"folder": ""}
    return new_page(request, auth, kind, form=RemoteForm(values=values))


@router.post("")
def create_storage(
    request: Request, auth: Admin, items: FormItems, db: Session = Depends(get_db)
) -> Response:
    kind = last(items, "kind") or "local"
    if kind not in KINDS:
        raise HTTPException(status_code=422, detail="Unknown storage kind.")
    name, enabled = last(items, "name").strip(), last(items, "enabled") == "1"
    if kind == "local":
        form = StorageForm(name, last(items, "path").strip(), enabled)
        path_errors, root = validate_local(request, form)
        errors = name_errors(db, name) + path_errors
        if errors or root is None:
            db.rollback()
            return new_page(request, auth, kind, 422, form=form, errors=errors)
        config: dict[str, Any] = {"path": root}
    else:
        require_remote_editor(auth)
        help_texts(request)  # refuses while rclone's options do not match the allowlist
        parsed = options.parse(kind, items, None)
        errors = name_errors(db, name) + parsed.errors
        if errors or parsed.config is None:
            db.rollback()
            form = RemoteForm(name, enabled, parsed.shown)
            return new_page(request, auth, kind, 422, form=form, errors=errors)
        config = parsed.config
    target = StorageTarget(name=name, kind=kind, config_enc=store(request, config), enabled=enabled)
    db.add(target)
    db.flush()
    audit.record(
        db,
        actor=auth.user.username,
        action="storage.create",
        target=f"storage:{target.id}",
        ip=client_ip(request),
        details=summary(request, target),
    )
    db.commit()
    return see_other(request, f"/storage/{target.id}")


# SFTP HOST KEYS


def typed_values(backend: options.Backend, items: list[tuple[str, Any]]) -> dict[str, str]:
    """The non-secret options and folder as submitted, for showing the form again."""
    values = {}
    for option in backend.options:
        if not option.secret:
            raw = last(items, options.OPTION_PREFIX + option.name)
            values[option.name] = ("true" if raw else "false") if option.type == "bool" else raw
    values["folder"] = last(items, "folder")
    return values


@router.post("/host-key")
def fetch_host_key(
    request: Request,
    auth: Admin,
    items: FormItems,
    storage_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> Response:
    """Fills the form's sftp host key (a new target's, or storage_id's) with the one the
    server at the typed host and port presents, and shows its fingerprint to compare. It
    connects where the request says, so it needs what saving needs: a superadmin with a
    recent password check. Stores and trusts nothing; saving the form does."""
    require_remote_editor(auth)
    target = get_target(db, storage_id) if storage_id is not None else None
    if (target.kind if target is not None else last(items, "kind")) != "sftp":
        raise HTTPException(status_code=404)
    backend = options.BACKENDS["sftp"]
    values = typed_values(backend, items)
    by_name = {o.name: o for o in backend.options}
    host, error = options.check_value(by_name["host"], values["host"].strip())
    port, port_error = options.check_value(by_name["port"], values["port"].strip())
    error = error or port_error
    if error is None and ":" in host:
        error = "SFTP storage needs a host name or an IPv4 address."
    fetched = None
    username = auth.user.username  # read before the rollback expires auth.user
    if error is None:
        db.rollback()  # no write lock while waiting on the network
        try:
            line, fingerprint = scan_now(host, int(port))
        except ssh.SSHKeyError as exc:
            error = str(exc)
        else:
            algorithm, data = line.split()[1:3]
            values["host_keys"] = f"{algorithm} {data}"
            fetched = {"algorithm": algorithm, "fingerprint": fingerprint}
    audit.record(
        db,
        actor=username,
        action="storage.hostkey_fetch",
        target=f"storage:{storage_id}" if storage_id is not None else None,
        outcome="success" if error is None else "failure",
        ip=client_ip(request),
        details={"host": host, "port": port}
        | ({"fingerprint": fetched["fingerprint"]} if fetched else {"error": error}),
    )
    db.commit()
    name, enabled = last(items, "name").strip(), last(items, "enabled") == "1"
    status = 200 if error is None else 422
    if target is None:
        form = RemoteForm(name, enabled, values, fetched=fetched, fetch_error=error)
        return new_page(request, auth, "sftp", status, form=form)
    target = get_target(db, target.id)
    stored = remote_form(target, load_config(request, target)).stored
    form = RemoteForm(name, enabled, values, stored, fetched, error)
    return edit_page(request, db, auth, target, status, form=form)


# WEBDAV CERTIFICATES


@router.post("/certificate")
def fetch_certificate(
    request: Request,
    auth: Admin,
    items: FormItems,
    storage_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> Response:
    """Fills the form's WebDAV server certificate with the one the server at the typed URL
    presents, and shows it to compare, like fetch_host_key. A certificate a public authority
    already vouches for is shown but not filled: pinning it would break at its renewal."""
    require_remote_editor(auth)
    target = get_target(db, storage_id) if storage_id is not None else None
    if (target.kind if target is not None else last(items, "kind")) != "webdav":
        raise HTTPException(status_code=404)
    backend = options.BACKENDS["webdav"]
    values = typed_values(backend, items)
    by_name = {o.name: o for o in backend.options}
    url, error = options.check_value(by_name["url"], values["url"].strip())
    parts = urlsplit(url)
    host, port = parts.hostname or "", parts.port or 443
    fetched = None
    username = auth.user.username  # read before the rollback expires auth.user
    if error is None:
        db.rollback()  # no write lock while waiting on the network
        try:
            cert, trusted = certs.fetch(host, port)
        except certs.CertificateError as exc:
            error = str(exc)
        else:
            fetched = certs.details(cert) | {"trusted": trusted}
            if not trusted:
                error = certs.problem(cert, host)
                if error is None:
                    values["tls_cert"] = certs.pem(cert)
    audit.record(
        db,
        actor=username,
        action="storage.cert_fetch",
        target=f"storage:{storage_id}" if storage_id is not None else None,
        outcome="success" if error is None else "failure",
        ip=client_ip(request),
        details={"host": host, "port": port}
        | ({"fingerprint": fetched["fingerprint"]} if fetched else {})
        | ({"error": error} if error else {}),
    )
    db.commit()
    name, enabled = last(items, "name").strip(), last(items, "enabled") == "1"
    status = 200 if error is None else 422
    if target is None:
        form = RemoteForm(name, enabled, values, fetched=fetched, fetch_error=error)
        return new_page(request, auth, "webdav", status, form=form)
    target = get_target(db, target.id)
    stored = remote_form(target, load_config(request, target)).stored
    form = RemoteForm(name, enabled, values, stored, fetched, error)
    return edit_page(request, db, auth, target, status, form=form)


# GOOGLE DRIVE


def google_status(config: dict[str, Any] | None) -> str:
    if not config or not config.get("token"):
        return "not connected"
    return "reconnect required" if config.get("reconnect") else "connected"


def drive_target(db: Session, storage_id: int) -> StorageTarget:
    target = get_target(db, storage_id)
    if target.kind != "drive":
        raise HTTPException(status_code=404)
    return target


def connect(
    request: Request,
    db: Session,
    auth: Auth,
    storage_id: int,
    flow: gdrive_oauth.Flow | None,
    code: str,
    error: str | None = None,
) -> str | None:
    """Completes a flow taken for storage_id (or records error, when there is none): trades
    the code for tokens and stores them on the target. Returns the error to show, or None.
    Audited either way."""
    username = auth.user.username  # read before the rollback expires auth.user
    if flow is not None and error is None:
        try:
            stored = (load_config(request, get_target(db, storage_id)) or {}).get("options", {})
            if not stored.get("client_id") or not stored.get("client_secret"):
                raise gdrive_oauth.OAuthError(f"The settings {UNREADABLE}.")
            unchanged(flow, stored)
            db.rollback()  # no write lock while waiting on Google
            token = gdrive_oauth.exchange(code, flow, stored["client_id"], stored["client_secret"])
            target = get_target(db, storage_id)
            config = load_config(request, target)
            if config is None:
                raise gdrive_oauth.OAuthError(f"The settings {UNREADABLE}.")
            unchanged(flow, config.get("options", {}))
        except gdrive_oauth.OAuthError as exc:
            error = str(exc)
        else:
            config = {k: v for k, v in config.items() if k != "reconnect"}
            target.config_enc = store(request, config | {"token": token})
    audit.record(
        db,
        actor=username,
        action="storage.oauth_connect",
        target=f"storage:{storage_id}",
        outcome="success" if error is None else "failure",
        ip=client_ip(request),
        details={"error": error} if error else {},
    )
    db.commit()
    return error


def unchanged(flow: gdrive_oauth.Flow, stored: dict[str, Any]) -> None:
    """The target still has the client and scope the consent page asked for."""
    if (stored.get("client_id"), stored.get("scope", "drive.file")) != (flow.client_id, flow.scope):
        raise gdrive_oauth.OAuthError("The OAuth client or access changed. Connect again.")


@router.get("/oauth/guide")
def oauth_guide(request: Request, auth: Admin) -> Response:
    callback = request.app.state.settings.base_url.rstrip("/") + gdrive_oauth.CALLBACK_PATH
    return render(request, "storage/oauth_guide.html", auth=auth, callback=callback)


@router.get("/oauth/callback")
def oauth_callback(
    request: Request,
    auth: Admin,
    state: str = Query(default="", max_length=64),
    code: str = Query(default="", max_length=2048),
    error: str = Query(default="", max_length=64),
    db: Session = Depends(get_db),
) -> Response:
    """Where Google sends the browser back in redirect mode. A GET that writes: its guard
    is the flow (gdrive_oauth.Flows), single-use and bound to the user who started it."""
    if auth.user.role < Role.superadmin:
        raise HTTPException(status_code=403, detail="Only a superadmin can connect storage.")
    try:
        flow = request.app.state.oauth_flows.take(state, auth.user.id)
    except gdrive_oauth.OAuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    drive_target(db, flow.storage_id)
    problem = connect(
        request,
        db,
        auth,
        flow.storage_id,
        flow,
        code,
        gdrive_oauth.denied(error) if error else None,
    )
    if problem is not None:
        return edit_page(request, db, auth, get_target(db, flow.storage_id), 400, errors=[problem])
    return see_other(request, f"/storage/{flow.storage_id}")


@router.post("/{storage_id}/oauth/start")
def oauth_start(
    request: Request,
    storage_id: int,
    auth: Admin,
    items: FormItems,
    db: Session = Depends(get_db),
) -> Response:
    """Starts a flow. Redirect mode sends the browser to Google (HX-Redirect: a plain form
    redirect to another origin is blocked by CSP form-action); paste mode shows the link
    and the field for the address Google redirects to."""
    require_remote_editor(auth)
    target = drive_target(db, storage_id)
    mode = last(items, "mode")
    if mode not in gdrive_oauth.MODES:
        raise HTTPException(status_code=422, detail="Choose how to connect.")
    config = load_config(request, target)
    stored = (config or {}).get("options", {})
    client_id, scope = stored.get("client_id"), stored.get("scope", "drive.file")
    if not client_id or scope not in gdrive_oauth.SCOPES:
        return edit_page(request, db, auth, target, 422, errors=[f"The settings {UNREADABLE}."])
    redirect = gdrive_oauth.redirect_uri(mode, request.app.state.settings.base_url)
    flows: gdrive_oauth.Flows = request.app.state.oauth_flows
    state, challenge = flows.start(auth.user.id, target.id, redirect, client_id, scope)
    url = gdrive_oauth.authorize_url(client_id, scope, redirect, state, challenge)
    audit.record(
        db,
        actor=auth.user.username,
        action="storage.oauth_start",
        target=f"storage:{target.id}",
        ip=client_ip(request),
        details={"mode": mode, "redirect_uri": redirect},
    )
    db.commit()
    if mode == "redirect" and request.headers.get("hx-request") == "true":
        return Response(status_code=204, headers={"HX-Redirect": url})
    return edit_page(request, db, auth, target, google_flow={"mode": mode, "url": url})


@router.post("/{storage_id}/oauth/paste")
def oauth_paste(
    request: Request,
    storage_id: int,
    auth: Admin,
    items: FormItems,
    db: Session = Depends(get_db),
) -> Response:
    """Completes a paste-mode flow from the address Google redirected the browser to."""
    require_remote_editor(auth)
    drive_target(db, storage_id)
    try:
        state, code, arrived_at = gdrive_oauth.pasted(last(items, "url"))
        flow = request.app.state.oauth_flows.take(state, auth.user.id, storage_id)
        if flow.redirect_uri != arrived_at:
            raise gdrive_oauth.OAuthError("That is not the address Google redirected to.")
    except gdrive_oauth.OAuthError as exc:
        audit.record(
            db,
            actor=auth.user.username,
            action="storage.oauth_connect",
            target=f"storage:{storage_id}",
            outcome="failure",
            ip=client_ip(request),
            details={"error": str(exc)},
        )
        db.commit()
        return edit_page(request, db, auth, get_target(db, storage_id), 422, errors=[str(exc)])
    error = connect(request, db, auth, storage_id, flow, code)
    if error is not None:
        return edit_page(request, db, auth, get_target(db, storage_id), 422, errors=[error])
    return see_other(request, f"/storage/{storage_id}")


# EDIT


@router.get("/{storage_id}")
def edit_storage(
    request: Request, storage_id: int, auth: Admin, db: Session = Depends(get_db)
) -> Response:
    return edit_page(request, db, auth, get_target(db, storage_id))


@router.post("/{storage_id}")
def update_storage(
    request: Request,
    storage_id: int,
    auth: Admin,
    items: FormItems,
    db: Session = Depends(get_db),
) -> Response:
    target = get_target(db, storage_id)
    name, enabled = last(items, "name").strip(), last(items, "enabled") == "1"
    changed: list[str] = []
    if target.kind == "local":
        form = StorageForm(name, last(items, "path").strip(), enabled)
        path_errors, root = validate_local(request, form)
        errors = name_errors(db, name, target.id) + path_errors
        if errors or root is None:
            db.rollback()
            return edit_page(request, db, auth, target, 422, form=form, errors=errors)
        config: dict[str, Any] = {"path": root}
    else:
        require_remote_editor(auth)
        help_texts(request)  # refuses while rclone's options do not match the allowlist
        stored = load_config(request, target) or {}
        parsed = options.parse(target.kind, items, stored)
        errors = name_errors(db, name, target.id) + parsed.errors
        if last(items, "kind") not in ("", target.kind):
            errors.append("The kind of a storage target cannot be changed.")
        if errors or parsed.config is None:
            db.rollback()
            secrets = remote_form(target, stored).stored
            form = RemoteForm(name, enabled, parsed.shown, secrets)
            return edit_page(request, db, auth, target, 422, form=form, errors=errors)
        config, changed = parsed.config, parsed.changed
        # Google's tokens belong to the OAuth client and its scope: kept unless those change.
        if target.kind == "drive" and not {"client_id", "scope"} & set(changed):
            config |= {k: v for k, v in stored.items() if k in ("token", "reconnect")}
    before = summary(request, target)
    target.name = name
    target.enabled = enabled
    target.config_enc = store(request, config)
    after = summary(request, target)
    details: dict[str, Any] = {
        k: {"from": before[k], "to": after[k]} for k in before if before[k] != after[k]
    }
    if changed:
        details["options_changed"] = changed  # names only, never values
    audit.record(
        db,
        actor=auth.user.username,
        action="storage.update",
        target=f"storage:{target.id}",
        ip=client_ip(request),
        details=details,
    )
    db.commit()
    return see_other(request, f"/storage/{target.id}")


@router.post("/{storage_id}/delete")
def delete_storage(
    request: Request, storage_id: int, auth: Admin, db: Session = Depends(get_db)
) -> Response:
    target = get_target(db, storage_id)
    if target.kind != "local":
        require_remote_editor(auth)
    users = db.scalars(select(Job.name).where(Job.storage_target_id == target.id)).all()
    if users:
        db.rollback()
        error = f"Jobs still use this storage: {', '.join(users)}. Move or delete them first."
        return edit_page(request, db, auth, target, 409, errors=[error])
    catalogued = db.scalar(
        select(func.count()).select_from(Backup).where(Backup.storage_target_id == target.id)
    )
    audit.record(
        db,
        actor=auth.user.username,
        action="storage.delete",
        target=f"storage:{target.id}",
        ip=client_ip(request),
        details=summary(request, target) | {"catalog_entries_removed": catalogued},
    )
    # The archives stay where they are; only drydock's catalog entries go.
    db.execute(delete(Backup).where(Backup.storage_target_id == target.id))
    db.delete(target)
    db.commit()
    return see_other(request, "/storage")


def remote_backend(
    request: Request, target: StorageTarget, *, mark_reconnect: bool = False
) -> RcloneBackend:
    """A remote target's backend. Raises StorageError (safe to show). With mark_reconnect,
    Google refusing a drive target's token marks it "reconnect required": never from a GET,
    which writes nothing."""
    config = load_config(request, target)
    if config is None:
        raise StorageError(f"The settings {UNREADABLE}.")
    state, storage_id = request.app.state, target.id
    return RcloneBackend(
        state.rclone,
        target.kind,
        config,
        state.settings.staging_dir,
        (lambda token: state.mark_reconnect(storage_id, token)) if mark_reconnect else None,
    )


@router.post("/{storage_id}/test")
def test_storage(
    request: Request, storage_id: int, auth: Admin, db: Session = Depends(get_db)
) -> Response:
    """Writes and removes a probe file: in a local root, or on remote storage (through
    rclone, which also proves the host key and the login)."""
    target = get_target(db, storage_id)
    where = location(request, target)
    username = auth.user.username  # read before the rollback expires auth.user
    error: str | None = None
    try:
        if target.kind == "local":
            LocalStorage(where, request.app.state.settings).test()
        elif target.kind in REMOTE_KINDS:
            backend = remote_backend(request, target, mark_reconnect=True)
            db.rollback()  # no write lock while on the network
            backend.test()
            target = get_target(db, storage_id)
        else:
            error = REMOTE_LATER
    except StorageError as exc:
        error = str(exc)
        target = get_target(db, storage_id)
    key = "path" if target.kind == "local" else "location"
    audit.record(
        db,
        actor=username,
        action="storage.test",
        target=f"storage:{target.id}",
        outcome="success" if error is None else "failure",
        ip=client_ip(request),
        details={key: where} if error is None else {key: where, "error": error},
    )
    db.commit()
    return edit_page(request, db, auth, target, test={"error": error})


# BROWSE FOR A SHARE AND FOLDER

BROWSABLE = ("smb",)


def browsable_target(db: Session, storage_id: int) -> StorageTarget:
    target = get_target(db, storage_id)
    if target.kind not in BROWSABLE:
        raise HTTPException(status_code=404)
    return target


def parent_of(path: str) -> str:
    return path.rpartition("/")[0]


@router.post("/{storage_id}/browse")
def browse_storage(
    request: Request,
    storage_id: int,
    auth: Admin,
    path: FormStr = "",
    db: Session = Depends(get_db),
) -> Response:
    """Lists the folders at path with the stored login, from the server's root (the shares).
    A superadmin only: the login reaches every share the account can see, not just the
    target's folder."""
    target = browsable_target(db, storage_id)
    require_remote_editor(auth)
    username = auth.user.username  # read before the rollback expires auth.user
    folder, error = options.check_folder(target.kind, path)
    entries: list[str] = []
    if error is None:
        try:
            backend = remote_backend(request, target)
            db.rollback()  # no write lock while on the network
            entries = backend.folders(folder)
        except StorageError as exc:
            error = str(exc)
        target = get_target(db, storage_id)
    audit.record(
        db,
        actor=username,
        action="storage.browse",
        target=f"storage:{target.id}",
        outcome="success" if error is None else "failure",
        ip=client_ip(request),
        details={"path": folder} if error is None else {"path": folder[:200], "error": error},
    )
    db.commit()
    valid = options.check_folder(target.kind, path)[1] is None
    browse = {
        "path": folder if valid else "",
        "parent": parent_of(folder) if valid else "",
        "entries": [f"{folder}/{name}" if folder else name for name in entries[:MAX_FOLDERS]],
        "cut": len(entries) > MAX_FOLDERS,
        "error": error,
    }
    return edit_page(request, db, auth, target, 422 if error else 200, browse=browse)


@router.post("/{storage_id}/folder")
def choose_folder(
    request: Request,
    storage_id: int,
    auth: Admin,
    folder: FormStr = "",
    db: Session = Depends(get_db),
) -> Response:
    """Stores the share and folder picked while browsing. The login stays the same, as when
    the folder is edited in the form."""
    target = browsable_target(db, storage_id)
    require_remote_editor(auth)
    help_texts(request)  # refuses while rclone's options do not match the allowlist
    chosen, error = options.check_folder(target.kind, folder)
    config = load_config(request, target)
    if error is None and not chosen:
        error = "Pick a share first."
    if error is None and config is None:
        error = f"The settings {UNREADABLE}."
    if error is not None or config is None:
        db.rollback()
        return edit_page(request, db, auth, target, 422, errors=[error])
    if config.get("folder") == chosen:
        db.rollback()
        return see_other(request, f"/storage/{target.id}")
    before = summary(request, target)
    target.config_enc = store(request, config | {"folder": chosen})
    after = summary(request, target)
    audit.record(
        db,
        actor=auth.user.username,
        action="storage.update",
        target=f"storage:{target.id}",
        ip=client_ip(request),
        details={k: {"from": before[k], "to": after[k]} for k in before if before[k] != after[k]}
        | {"options_changed": ["folder"]},
    )
    db.commit()
    return see_other(request, f"/storage/{target.id}")
