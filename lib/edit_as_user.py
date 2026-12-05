"""
edit_as_user — run $EDITOR on a copy of a root-owned file, as the user who
ran sudo, the way sudoedit does.

Whatever an editor loads runs as whoever runs it: its plugins, its config,
and a config in the directory it starts in (nvim's exrc, helix's .helix/,
emacs's dir-locals). Run as root, all of that runs as root. So the editor
gets a copy the user owns, in /var/tmp, and runs as the user; root reads
the copy back and the caller writes it where it belongs.

Reading it back is where the user could aim root at something else: the
copy sits in a directory the user can write, so it could be swapped for a
symlink to, or a hard link of, a file only root can read, whose contents
would then land in /etc/workloads.d. It is read only if it is still a
regular file the user owns with one link, opened without following a
symlink.
"""
import os
import pwd
import shlex
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

EDIT_DIR = Path("/var/tmp")


class EditRefused(Exception):
    """An edit root will not make: an editor it would have to run as root
    for someone, or a copy it will not read back."""


EDITOR_VARIABLES = ("SUDO_EDITOR", "VISUAL", "EDITOR")


def editor_argv(editor: str | None = None) -> list:
    """Return the argv for the user's editor: `editor` (--editor), else the
    first of SUDO_EDITOR, VISUAL and EDITOR that is set, as sudoedit reads
    them, else nano.

    sudo's env_reset drops all three before workloadctl starts, which is why
    --editor exists: an argument reaches it where a variable would need
    SETENV in sudoers. Either is safe to honour, since the editor runs as
    the user who ran sudo (edit_copy), never as root for them.

    Split so a value carrying flags (e.g. "code --wait", "emacs -nw") is honored
    instead of being treated as one impossible argv[0]. Falls back to nano if
    the value is malformed (unbalanced quotes make shlex.split raise
    ValueError) rather than crashing `workloadctl edit`.
    """
    source, value = "--editor", editor
    if not value:
        source, value = next(((f"${name}", os.environ[name]) for name in EDITOR_VARIABLES
                              if os.environ.get(name)), ("", ""))
    try:
        return shlex.split(value or "nano") or ["nano"]
    except ValueError:
        print(f"Warning: {source} is malformed; falling back to nano", file=sys.stderr)
        return ["nano"]


def add_editor_argument(parser) -> None:
    """--editor, for a verb that opens one."""
    parser.add_argument(
        "--editor", metavar="CMD",
        help="the editor to run, as you, split as a shell would (default: "
             "$SUDO_EDITOR, $VISUAL or $EDITOR where sudo kept them, else nano)")


def invoking_user() -> pwd.struct_passwd | None:
    """The user sudo ran this for, or None where it was root itself.

    Raises EditRefused where sudo names a user it cannot be: a SUDO_UID
    that is not a number, or is no user here. Running the editor as root
    then would hand that user's --editor a root shell, the very thing
    edit_copy is for.
    """
    given = os.environ.get("SUDO_UID", "")
    if not given:
        return None
    try:
        uid = int(given)
    except ValueError:
        raise EditRefused(f"SUDO_UID is {given!r}, not a user id; "
                          "the editor would run as root") from None
    if uid == 0:
        return None
    try:
        return pwd.getpwuid(uid)
    except KeyError:
        raise EditRefused(f"sudo ran this for uid {uid}, who is no user "
                          "here; the editor would run as root") from None


def _user_env(user: pwd.struct_passwd) -> dict:
    """The environment sudo passed on, as the user's own: their HOME, and
    none of sudo's variables."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("SUDO_")}
    env.update(HOME=user.pw_dir, USER=user.pw_name, LOGNAME=user.pw_name,
               SHELL=user.pw_shell or "/bin/sh")
    return env


def edit_copy(content: bytes, editor_argv: list, *, prefix: str,
              suffix: str) -> tuple[int, bytes | None]:
    """(the editor's exit status, the copy's contents after it), the copy
    holding `content` first; None for the contents where the editor
    failed. Runs the editor as invoking_user() where there is one, else as
    this process. Raises EditRefused, before any copy is made, for a user
    sudo names who is not one here, and for a copy it will not read back."""
    user = invoking_user()
    fd, name = tempfile.mkstemp(dir=EDIT_DIR, prefix=prefix, suffix=suffix)
    path = Path(name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(content)
            if user is not None:
                os.fchown(f.fileno(), user.pw_uid, user.pw_gid)
        if user is None:
            result = subprocess.run([*editor_argv, name])
        else:
            home = user.pw_dir if os.path.isdir(user.pw_dir) else "/"
            result = subprocess.run(
                [*editor_argv, name], user=user.pw_uid, group=user.pw_gid,
                extra_groups=os.getgrouplist(user.pw_name, user.pw_gid),
                env=_user_env(user), cwd=home, umask=0o077)
        if result.returncode != 0:
            return result.returncode, None
        return 0, _read_back(path, user)
    finally:
        path.unlink(missing_ok=True)


def _read_back(path: Path, user: pwd.struct_passwd | None) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise EditRefused(f"{path} could not be read back: {e}") from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise EditRefused(f"{path} is no longer a regular file")
        if st.st_nlink != 1:
            raise EditRefused(f"{path} has another link")
        if user is not None and st.st_uid != user.pw_uid:
            raise EditRefused(f"{path} is no longer {user.pw_name}'s")
        return f.read()
