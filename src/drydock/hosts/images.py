"""Pruning a host's images: what the images page's Prune images (routes/images.py) and the
schedule on the settings page (jobs/scheduler.py) both do.

"dangling" removes the untagged images no container uses (`docker image prune`); "unused"
every image no container uses, stopped ones included (`docker image prune -a`). The daemon
decides what is in use; nothing is forced."""

from typing import Any

import docker.errors
import requests

from drydock.hosts.client import DockerHandle

PRUNE_TIMEOUT = 300  # a daemon with many images takes a while
# Mode: (what the outcome calls the images, Docker's prune filters).
PRUNES: dict[str, tuple[str, dict[str, Any]]] = {
    "dangling": ("untagged", {"dangling": True}),
    "unused": ("unused", {"dangling": False}),
}


def image_error(exc: BaseException) -> str:
    """Safe to show: the daemon's own text is not quoted (it can name paths)."""
    if isinstance(exc, docker.errors.NotFound):
        return "No such image any more."
    if isinstance(exc, docker.errors.APIError):
        if exc.status_code == 409:
            return "Docker refused: a container uses it or another image depends on it."
        return f"The Docker daemon answered HTTP {exc.status_code or 'an error'}."
    return "Cannot reach the Docker daemon."


def prune(handle: DockerHandle, mode: str) -> tuple[int, int, str | None]:
    """Blocking; closes the handle. (images removed, bytes reclaimed, an error that is safe
    to show or None)."""
    try:
        api = handle.client.api
        # Docker lists layers among what it deleted: count the images instead.
        before = {str(i.get("Id")) for i in api.images()}
        found = api.prune_images(filters=PRUNES[mode][1])
        after = {str(i.get("Id")) for i in api.images()}
    except docker.errors.APIError as exc:
        if exc.status_code == 409:
            return 0, 0, "Docker is pruning already."
        return 0, 0, image_error(exc)
    except (docker.errors.DockerException, requests.RequestException) as exc:
        return 0, 0, image_error(exc)
    finally:
        handle.close()
    reclaimed = found.get("SpaceReclaimed") if isinstance(found, dict) else None
    return len(before - after), reclaimed if isinstance(reclaimed, int) else 0, None
