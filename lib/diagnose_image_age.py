#!/usr/bin/env python3
"""Whether a workload's images are older than an image should get.

An image stays as it was pulled or built until someone refreshes it, and
the known vulnerabilities in it grow while it sits. Nothing
refreshes it unattended: a host takes a newer one on `update` or `build`,
so diagnose says when one is due.

Installed to /usr/libexec/workloadctl/diagnose_image_age.py.
"""

from datetime import datetime, timezone

# Past this, an image is reported stale. The self-built images are rebuilt
# weekly in CI, so one this old has newer builds waiting.
IMAGE_STALE_DAYS = 30


def image_created(info: dict) -> datetime | None:
    """When podman says the image was built, or None if it does not."""
    created = info.get("Created") if isinstance(info, dict) else None
    if not isinstance(created, str) or not created:
        return None
    # podman writes nanoseconds; fromisoformat takes up to microseconds.
    stamp = created.replace("Z", "+00:00")
    head, dot, rest = stamp.partition(".")
    if dot:
        digits = rest[:len(rest) - len(rest.lstrip("0123456789"))]
        zone = rest[len(digits):]
        stamp = f"{head}.{digits[:6]}{zone}"
    try:
        when = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def image_age_check(name, check_name, image, pull, info, now=None):
    """(check, passed, message, fix, warning) for one image's age, or None
    when podman gives no build time to judge it by.

    An old image is a warning, never a failure: it is not a fault in the
    workload, and an image pinned to a release stays as old as that release
    however often it is pulled."""
    created = image_created(info)
    if created is None:
        return None
    now = now or datetime.now(timezone.utc)
    days = (now - created).days
    when = created.date().isoformat()
    if days <= IMAGE_STALE_DAYS:
        return (check_name, True, f"Image {image} built {days} days ago ({when})",
                None, False)
    return (check_name, True,
            f"Image {image} built {days} days ago ({when}), past "
            f"{IMAGE_STALE_DAYS}", _stale_fix(name, image, pull), True)


def _stale_fix(name, image, pull):
    """How to get a newer image: rebuild a built one, change a digest, and
    for a tag either pull again or, if the tag names one release, change it."""
    if pull == "never":
        return (f"Rebuild it: workloadctl build {name}, "
                f"then workloadctl recreate {name}")
    if "@" in image:
        return (f"It is pinned by digest: change the image in the TOML "
                f"(workloadctl edit {name}), then workloadctl update {name}")
    tag = _tag(image)
    return (f"Pull a newer one: workloadctl update {name}. If the tag {tag!r} "
            f"names one release, update pulls the same image: change the tag "
            f"in the TOML (workloadctl edit {name}) first")


def _tag(image):
    """The image reference's tag, or "latest" when it names none."""
    last = image.rsplit("/", 1)[-1]
    return last.rsplit(":", 1)[1] if ":" in last else "latest"
