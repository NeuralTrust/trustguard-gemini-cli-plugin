"""Choose the next Dev version and package both clients from its Git commit."""

import argparse
import hashlib
import json
import re
import runpy
import subprocess
import sys
from pathlib import Path

import release


DEV_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+-dev\.[0-9]+")
MACOS = Path("managed/macos")
PACKAGE = (
    "gemini-extension.json", "hooks", "skills", "assets", "LICENSE",
    "scripts/install-antigravity-hooks.py", "managed/macos",
)


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def plan(manual: bool) -> None:
    # The stable workflow may already have tagged this merge.
    tags = git("tag", "--points-at", "HEAD").splitlines()
    if not manual and any(re.fullmatch(r"v\d+\.\d+\.\d+", tag) for tag in tags):
        return
    stable = subprocess.check_output([sys.executable, "scripts/release.py", "plan"], text=True)
    fields = dict(line.split("=", 1) for line in stable.splitlines())
    if fields["mode"] == "publish":
        return
    base = fields["version"]
    if fields["mode"] != "prepare" or not re.fullmatch(r"\d+\.\d+\.\d+", base):
        raise SystemExit("unexpected stable release plan")
    prefix = f"v{base}-dev."
    numbers = [int(tag[len(prefix):]) for tag in git("tag", "-l", prefix + "*").splitlines()
               if tag[len(prefix):].isdigit()]
    print(f"{base}-dev.{max(numbers, default=0) + 1}")


def prepare(version: str) -> None:
    if not DEV_VERSION.fullmatch(version):
        raise SystemExit("expected a Dev version")
    release.set_version(version)

    # Reuse the native registrations, replacing only the launcher. Each client
    # can move to another signed version without switching the other's binary.
    def launcher(client: str) -> Path:
        root = Path("/Library/Application Support/TrustGuard")
        return root / f"{client}-dev" / "releases" / version / "trustguard-hook.sh"

    gemini = json.loads(Path("hooks/hooks.json").read_text())["hooks"]
    for groups in gemini.values():
        for group in groups:
            for handler in group["hooks"]:
                handler["command"] = f'sh "{launcher("gemini-cli")}"'
    installer = runpy.run_path("scripts/install-antigravity-hooks.py")
    sh = launcher("antigravity")
    antigravity = {installer["HOOK_NAME"]: installer["trustguard_block"](sh, sh.with_suffix(".ps1"))}
    for name, data in (("gemini-cli", {"hooks": gemini}), ("antigravity", antigravity)):
        (MACOS / f"{name}.json").write_text(json.dumps(data, indent=2) + "\n")


def package() -> None:
    version = json.loads(release.EXTENSION_JSON.read_text())["version"]
    if not DEV_VERSION.fullmatch(version):
        raise SystemExit("expected a Dev version")
    release.verify(version)
    git("diff", "--quiet", "HEAD", "--", *PACKAGE, "cli")
    # Include the generated files only if they belong to the candidate commit.
    git("ls-files", "--error-unmatch", "managed/macos/gemini-cli.json", "managed/macos/antigravity.json")
    dist = Path("dist")
    prefix = f"trustguard-gemini-cli_{version}_"
    archive = dist / (prefix + "plugin.tar.gz")
    git("archive", "--format=tar.gz", "-o", str(archive), "HEAD", "--", *PACKAGE)
    build = dist / (prefix + "build.json")
    provenance = {"version": version, "source": git("rev-parse", "HEAD^"), "commit": git("rev-parse", "HEAD")}
    build.write_text(json.dumps(provenance, indent=2) + "\n")
    with (dist / "SHA256SUMS").open("a") as sums:
        for path in (archive, build):
            print(hashlib.sha256(path.read_bytes()).hexdigest(), path.name, sep="  ", file=sums)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("plan").add_argument("event", choices=["push", "workflow_dispatch"])
    commands.add_parser("prepare").add_argument("version")
    commands.add_parser("package")
    args = parser.parse_args()
    if args.command == "plan":
        plan(args.event == "workflow_dispatch")
    elif args.command == "prepare":
        prepare(args.version)
    else:
        package()
