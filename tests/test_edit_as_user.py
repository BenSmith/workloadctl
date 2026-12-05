"""edit_as_user: the editor runs as the user who ran sudo, on a copy, and
root reads back only that user's own regular file."""

import os
import pwd
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import edit_as_user


class EditCopyTest(unittest.TestCase):

    def setUp(self):
        self.dir = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.object(edit_as_user, "EDIT_DIR", self.dir))
        self.me = pwd.getpwuid(os.getuid())

    def _edit(self, editor, *, sudo_uid=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("SUDO_")}
        if sudo_uid is not None:
            env["SUDO_UID"] = str(sudo_uid)
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(edit_as_user.subprocess, "run", editor):
            return edit_as_user.edit_copy(b"old\n", ["vi"], prefix="app-",
                                          suffix=".toml")

    @unittest.skipIf(os.getuid() == 0, "needs a user sudo could have run for")
    def test_the_editor_runs_as_the_sudo_user_on_their_own_copy(self):
        seen = {}

        def editor(argv, **kw):
            path = Path(argv[-1])
            seen.update(kw, path=path, owner=path.stat().st_uid,
                        text=path.read_text())
            path.write_text("new\n")
            return mock.Mock(returncode=0)

        code, edited = self._edit(editor, sudo_uid=self.me.pw_uid)
        self.assertEqual((code, edited), (0, b"new\n"))
        self.assertEqual(seen["user"], self.me.pw_uid)
        self.assertEqual(seen["group"], self.me.pw_gid)
        self.assertEqual(seen["env"]["HOME"], self.me.pw_dir)
        self.assertNotIn("SUDO_UID", seen["env"])
        self.assertEqual(seen["umask"], 0o077)
        self.assertEqual(seen["owner"], self.me.pw_uid)
        self.assertEqual(seen["text"], "old\n")
        self.assertEqual(seen["path"].parent, self.dir)
        self.assertTrue(seen["path"].name.endswith(".toml"))
        self.assertFalse(seen["path"].exists(), "the copy outlived the edit")

    def test_as_root_itself_the_editor_runs_as_this_process(self):
        seen = {}

        def editor(argv, **kw):
            seen.update(kw)
            return mock.Mock(returncode=0)

        code, edited = self._edit(editor)
        self.assertEqual((code, edited), (0, b"old\n"))
        self.assertNotIn("user", seen)

    def test_a_failed_editor_gives_nothing_back(self):
        code, edited = self._edit(lambda argv, **kw: mock.Mock(returncode=3))
        self.assertEqual((code, edited), (3, None))
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_a_copy_swapped_for_a_symlink_is_not_followed(self):
        secret = self.dir / "secret"
        secret.write_text("root only\n")

        def editor(argv, **kw):
            os.unlink(argv[-1])
            os.symlink(secret, argv[-1])
            return mock.Mock(returncode=0)

        with self.assertRaises(edit_as_user.EditRefused):
            self._edit(editor)

    def test_a_copy_swapped_for_a_hard_link_is_refused(self):
        secret = self.dir / "secret"
        secret.write_text("root only\n")

        def editor(argv, **kw):
            os.unlink(argv[-1])
            os.link(secret, argv[-1])
            return mock.Mock(returncode=0)

        with self.assertRaises(edit_as_user.EditRefused):
            self._edit(editor)

    @unittest.skipIf(os.getuid() == 0, "needs a user sudo could have run for")
    def test_a_copy_that_is_no_longer_the_user_s_is_refused(self):
        def editor(argv, **kw):
            return mock.Mock(returncode=0)

        # The copy is ours; sudo said it ran for someone else.
        other = next(p for p in pwd.getpwall()
                     if p.pw_uid not in (0, self.me.pw_uid))
        with mock.patch.object(edit_as_user.os, "fchown"), \
                self.assertRaises(edit_as_user.EditRefused):
            self._edit(editor, sudo_uid=other.pw_uid)

    def test_a_sudo_uid_that_is_no_user_here_is_refused_not_run_as_root(self):
        # Run as root instead, the --editor sudo's user gave would be a
        # root shell for them.
        ran = []
        nobody = max(p.pw_uid for p in pwd.getpwall()) + 1
        for given in (str(nobody), "ben"):
            with self.subTest(SUDO_UID=given), \
                    self.assertRaises(edit_as_user.EditRefused):
                self._edit(lambda argv, **kw: ran.append(argv), sudo_uid=given)
        self.assertEqual(ran, [])
        self.assertEqual(list(self.dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
