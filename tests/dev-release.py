"""Exercise release planning and both Dev hook packages without installing them."""

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


class DevReleaseTest(unittest.TestCase):
    def command(self, *args):
        return subprocess.check_output(args, cwd=self.root, text=True).strip()

    def dev(self, *args):
        return self.command(sys.executable, "-B", "scripts/dev-release.py", *args)

    def stable(self, *args):
        return self.command(sys.executable, "scripts/release.py", *args)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for folder in ("hooks", "skills", "assets", "managed", "scripts"):
            shutil.copytree(folder, self.root / folder)
        for name in ("gemini-extension.json", "LICENSE", "cli/main.go"):
            target = self.root / name
            target.parent.mkdir(exist_ok=True)
            shutil.copy(name, target)
        self.command("git", "init", "-q")
        self.command("git", "config", "user.name", "test")
        self.command("git", "config", "user.email", "test@example.invalid")
        self.command("git", "config", "commit.gpgsign", "false")
        self.command("git", "config", "tag.gpgsign", "false")
        self.stable("set-version", "1.2.3")
        self.command("git", "add", ".")
        self.command("git", "commit", "-qm", "stable")

    def test_release_toolchain(self):
        def toolchain(name):
            workflow = Path(f".github/workflows/{name}.yml").read_text()
            pin = re.search(r"^  GO_VERSION: '(\d+\.\d+\.\d+)'$", workflow, re.M)
            self.assertIsNotNone(pin)
            self.assertIn("GOTOOLCHAIN: local", workflow)
            self.assertIn("go-version: ${{ env.GO_VERSION }}", workflow)
            return pin.group(1)

        self.assertEqual(toolchain("release"), toolchain("dev-release"))

    def test_planners(self):
        # A stable release merge can be seen before or after tagging.
        self.assertEqual(self.dev("plan", "push"), "")
        self.assertEqual(self.dev("plan", "workflow_dispatch"), "")
        self.command("git", "tag", "v1.2.3")
        self.assertEqual(self.dev("plan", "push"), "")
        self.assertEqual(self.dev("plan", "workflow_dispatch"), "1.2.4-dev.1")
        self.command("git", "commit", "--allow-empty", "-qm", "feature")
        self.assertEqual(self.dev("plan", "push"), "1.2.4-dev.1")
        for suffix in ("1.2.4-dev.2", "1.2.4-dev.10", "1.2.4-dev.invalid", "1.2.3-dev.99"):
            self.command("git", "tag", "v" + suffix)
        self.assertEqual(self.dev("plan", "push"), "1.2.4-dev.11")
        self.assertEqual(self.stable("plan"), "mode=prepare\nversion=1.2.4")

    def test_package(self):
        version = "1.2.4-dev.11"
        prefix = f"trustguard-gemini-cli_{version}_"
        dist = self.root / "dist"
        dist.mkdir()
        # Stand in for build-dist.sh without six cross-compiles on every PR.
        with (dist / "SHA256SUMS").open("w") as sums:
            for platform in ("darwin", "linux", "windows"):
                for arch in ("amd64", "arm64"):
                    name = prefix + platform + "_" + arch + (".exe" if platform == "windows" else "")
                    data = name.encode()
                    (dist / name).write_bytes(data)
                    print(hashlib.sha256(data).hexdigest(), name, sep="  ", file=sums)
        self.dev("prepare", version)
        self.stable("pin", version)
        self.command("git", "add", "managed/macos")
        self.command("git", "commit", "-qam", "candidate")
        (self.root / "hooks/local-only").touch()
        self.dev("package")
        checksums = (dist / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(checksums), 8)
        for line in checksums:
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((dist / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(json.loads((dist / (prefix + "build.json")).read_text()), {
            "version": version,
            "source": self.command("git", "rev-parse", "HEAD^"),
            "commit": self.command("git", "rev-parse", "HEAD"),
        })
        with tarfile.open(dist / (prefix + "plugin.tar.gz")) as archive:
            files = {f.name: archive.extractfile(f).read() for f in archive if f.isfile()}
        tracked = self.command("git", "ls-files", "gemini-extension.json", "hooks", "skills",
                               "assets", "LICENSE", "scripts/install-antigravity-hooks.py", "managed/macos")
        self.assertEqual(files, {p: (self.root / p).read_bytes() for p in tracked.splitlines()})
        self.assertEqual(json.loads(files["gemini-extension.json"])["version"], version)
        self.assertIn("skills/setup-trustguard/SKILL.md", files)
        self.assertEqual(files["hooks/hooks.json"], Path("hooks/hooks.json").read_bytes())

        gemini = json.loads(files["managed/macos/gemini-cli.json"])["hooks"]
        self.assertEqual(set(gemini), {"BeforeAgent", "BeforeTool", "AfterTool"})
        antigravity = json.loads(files["managed/macos/antigravity.json"])["trustguard"]
        self.assertEqual(set(antigravity), {"PreToolUse", "PostToolUse", "PreInvocation", "PostInvocation", "Stop"})
        for client, events in (("gemini-cli", gemini), ("antigravity", antigravity)):
            path = f"/Library/Application Support/TrustGuard/{client}-dev/releases/{version}/trustguard-hook.sh"
            for event, groups in events.items():
                group, = groups
                if "Tool" in event:
                    self.assertEqual(group["matcher"], "*")
                handler, = group.get("hooks", groups)
                self.assertEqual(handler["timeout"], 30 if client == "antigravity" else 30000)
                args = [event] if client == "antigravity" else []
                self.assertEqual(shlex.split(handler["command"]), ["sh", path, *args])

    def test_launcher_uses_only_the_adjacent_binary(self):
        folder = self.root / "Application Support"
        folder.mkdir()
        launcher = folder / "trustguard-hook.sh"
        shutil.copy("managed/macos/trustguard-hook.sh", launcher)
        binary = folder / "trustguard-gemini-cli"
        env = dict(os.environ, PATH=f"{self.root}:/usr/bin:/bin")
        other = self.root / binary.name
        other.write_text("#!/bin/sh\nexit 0\n")
        other.chmod(0o755)
        missing = subprocess.run(["sh", launcher], env=env, capture_output=True)
        self.assertNotEqual(missing.returncode, 0)
        shutil.copy("tests/fixtures/fake-trustguard-gemini-cli.sh", binary)
        binary.chmod(0o755)
        for args in ([], ["PreToolUse"], ["Stop"]):
            answer = subprocess.check_output(["sh", launcher, *args], env=env, input="{}\n", text=True)
            expected = " ".join(["hook", *args])
            self.assertEqual(answer, f"binary={binary.name}\nargs={expected}\nstdin={{}}\n")


if __name__ == "__main__":
    unittest.main()
