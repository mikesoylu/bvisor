"""Exercise the piped installer without making network calls."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

INSTALL = Path(__file__).resolve().parents[1] / "install.sh"
SHA = "a" * 40
OTHER = "b" * 40
ASSET = "runb-linux-amd64"
MAIN = "main-" + SHA
DEV = "dev-" + OTHER

# Keep the actual checksum tool, binary invocation and final rename in the test.
TRANSPORT = r"""#!/usr/bin/env python3
import os
from pathlib import Path
import shutil
import sys
from urllib.parse import parse_qs, urlparse

args = sys.argv[1:]
root = Path(os.environ["FIXTURES"])
with (root / "requests").open("a") as log:
    print(Path(sys.argv[0]).name, *args, file=log)
if Path(sys.argv[0]).name == "gh":
    if args[0] == "api":
        page = parse_qs(urlparse(args[1]).query)["page"][0]
        print((root / ("page" + page)).read_text())
    else:
        assert args[:2] == ["release", "download"]
        for i, arg in enumerate(args):
            if arg == "--pattern":
                shutil.copy(root / args[i+1], Path(args[args.index("--dir")+1]))
else:
    url = urlparse(args[args.index("-o")-1])
    name = ("page" + parse_qs(url.query)["page"][0] if url.query
            else Path(url.path).name)
    shutil.copy(root / name, args[args.index("-o")+1])
"""


class Installer(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dest = self.root / ".local/bin"
        self.bin = self.dest / "runb"
        self.log = self.root / "requests"
        self.env = dict(os.environ, HOME=temp.name, PATH=f"{temp.name}:{os.environ['PATH']}",
                        FIXTURES=temp.name, BVISOR_INSTALL_DIR="")
        for tool in ["curl", "gh"]:
            command = self.root / tool
            command.write_text(TRANSPORT)
            command.chmod(0o755)
        self.release(MAIN)

    def release(self, tag):
        contents = f"#!/bin/sh\necho 'build: {tag}'\n".encode()
        (self.root / ASSET).write_bytes(contents)
        digest = hashlib.sha256(contents).hexdigest()
        (self.root / (ASSET + ".sha256")).write_text(f"{digest}  {ASSET}\n")

    def install(self, *flags, success=True):
        result = subprocess.run(["bash", "-s", "--", *flags], env=self.env,
                                input=INSTALL.read_bytes(), capture_output=True, timeout=10)
        self.assertEqual(result.returncode == 0, success, result)
        self.assertFalse(list(self.dest.glob(".runb.*")))
        return result

    def test_default(self):
        self.install()
        self.assertEqual(self.bin.stat().st_mode & 0o777, 0o755)
        self.assertIn(MAIN, self.bin.read_text())
        self.assertIn("mikesoylu/bvisor/releases/latest/download/" + ASSET, self.log.read_text())

    def test_dev(self):
        self.release(DEV)
        stable = dict(tag_name=MAIN, draft=False, prerelease=False)
        (self.root / "page1").write_text(json.dumps([stable] * 100))
        (self.root / "page2").write_text(json.dumps([
            dict(tag_name="dev-" + SHA, draft=True, prerelease=True),
            dict(tag_name="unrelated", draft=False, prerelease=True),
            dict(tag_name=DEV, draft=False, prerelease=True, id=2, published_at="2026-12-25T04:14:20Z")]))
        self.install("--dev")
        self.assertIn(DEV, self.bin.read_text())
        self.assertIn(f"/download/{DEV}/", self.log.read_text())

    def test_dev_uses_newest_publication_across_pages(self):
        self.release(DEV)
        stable = dict(tag_name=MAIN, draft=False, prerelease=False)
        previous = dict(tag_name="dev-" + SHA, draft=False, prerelease=True,
                        id=3, published_at="2026-12-25T04:00:40Z")
        newest = dict(previous, tag_name=DEV, id=2, published_at="2026-12-25T04:14:20Z")
        for first, last in [([previous], [newest]), ([previous, newest], [previous])]:
            (self.root / "page1").write_text(json.dumps(first + [stable] * (100 - len(first))))
            (self.root / "page2").write_text(json.dumps(last))
            self.log.write_text("")
            self.install("--gh", "--dev")
            self.assertIn("gh release download " + DEV, self.log.read_text())

    def test_authenticated_and_pinned(self):
        dest = self.root / "test bin"
        self.install("--gh", "--commit", SHA, "--dir", dest)
        self.assertIn(MAIN, (dest / "runb").read_text())
        self.assertIn("gh release download " + MAIN, self.log.read_text())
        self.release(DEV)
        self.install("--dev", "--commit", OTHER)
        self.assertIn(f"/download/{DEV}/", self.log.read_text())
        self.assertNotIn("api.github.com", self.log.read_text())

    def test_keep_previous_binary(self):
        self.install()
        original = self.bin.read_bytes()
        (self.root / ASSET).write_bytes(b"truncated")
        self.assertIn(b"SHA-256 mismatch", self.install(success=False).stderr)
        self.release(DEV)
        self.install(success=False)
        self.install("--dev", "--commit", SHA, success=False)
        self.install("--commit", "../invalid", success=False)
        (self.root / "page1").write_text("[]")
        self.install("--gh", "--dev", success=False)
        self.assertEqual(self.bin.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
