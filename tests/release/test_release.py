"""Release invariants, without network, publishing credentials or native SDKs."""

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


packager = load("release-package")
extractor = load("release-extract")
artifacts = load("release-artifacts")


class ArchiveTests(unittest.TestCase):
    def test_host_packaged_only_with_linux_daemon_and_exact_public_pin(self):
        for goos in ("linux", "darwin", "windows"):
            with self.subTest(goos=goos), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "scripts").mkdir()
                (root / "docs/design").mkdir(parents=True)
                (root / "bin").mkdir()
                for name in ("release-package.py", "release-extract.py"):
                    shutil.copy2(ROOT / "scripts" / name, root / "scripts" / name)
                (root / "LICENSE").write_text("license")
                (root / "docs/RELEASE_SUPPORT.md").write_text("support")
                (root / "docs/design/supervised-host-deployment.md").write_text("experimental")
                go = root / "bin/go"
                go.write_text(f'#!{sys.executable}\nimport pathlib,sys\n'
                              'out=pathlib.Path(sys.argv[sys.argv.index("-o")+1])\n'
                              'out.write_text("#!/usr/bin/env bash\\necho 1.2.3\\n")\n'
                              'out.chmod(0o755)\n')
                go.chmod(0o755)
                env = dict(isolated_git_environment(), PATH=str(root / "bin") + os.pathsep + os.environ["PATH"],
                           VERSION="1.2.3", GOOS=goos, GOARCH="amd64", SOURCE_DATE_EPOCH="1700000000")
                result = subprocess.run(["bash", str(ROOT / "scripts/release-build.sh")], cwd=root, env=env, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                extractor.extract(root / "dist", root / "extracted")
                payload = root / "extracted" / f"warmor-1.2.3-{goos}-amd64"
                host = payload / "warmor-policy-host"
                self.assertEqual(host.exists(), goos == "linux")
                self.assertFalse((payload / "warmor-policy-host.exe").exists())
                self.assertEqual((payload / "POLICY_HOST_SHA256").exists(), goos == "linux")
                if goos == "linux":
                    self.assertTrue((payload / "warmor-daemon").exists())
                    self.assertEqual((payload / "POLICY_HOST_SHA256").read_text().strip(), hashlib.sha256(host.read_bytes()).hexdigest())
                    self.assertIn("  POLICY_HOST_SHA256\n", (payload / "SHA256SUMS").read_text())

    def test_windows_packager_crlf_stdout_does_not_enter_archive_filename(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            (root / "docs").mkdir()
            (root / "bin").mkdir()
            for name in ("release-package.py", "release-extract.py"):
                shutil.copy2(ROOT / "scripts" / name, root / "scripts" / name)
            (root / "LICENSE").write_text("license")
            (root / "docs/RELEASE_SUPPORT.md").write_text("support")
            # Simulate native Windows Python's print translation while using
            # tiny executable stubs instead of cross-compiling actual tools.
            shim = root / "bin/python3"
            shim.write_text(f'#!{sys.executable}\nimport os,subprocess,sys\n'
                            f'python={sys.executable!r}\n'
                            'if sys.argv[1].endswith("release-package.py"):\n'
                            ' r=subprocess.run([python]+sys.argv[1:],capture_output=True)\n'
                            ' sys.stdout.buffer.write(r.stdout.replace(b"\\n",b"\\r\\n"))\n'
                            ' sys.exit(r.returncode)\n'
                            'os.execv(python,[python]+sys.argv[1:])\n')
            shim.chmod(0o755)
            go = root / "bin/go"
            go.write_text(f'#!{sys.executable}\nimport pathlib,sys\n'
                          'out=pathlib.Path(sys.argv[sys.argv.index("-o")+1])\n'
                          'out.write_text("#!/usr/bin/env bash\\necho 1.2.3\\n")\n'
                          'out.chmod(0o755)\n')
            go.chmod(0o755)
            env = dict(isolated_git_environment(), PATH=str(root / "bin") + os.pathsep + os.environ["PATH"],
                       VERSION="1.2.3", GOOS="windows", GOARCH="amd64", SOURCE_DATE_EPOCH="1700000000")
            result = subprocess.run(["bash", str(ROOT / "scripts/release-build.sh")], cwd=root, env=env, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertIn(b".zip\r\n", result.stdout)
            self.assertTrue((root / "dist/warmor-1.2.3-windows-amd64.zip").is_file())

    def test_reproducible_archives_checksums_and_extraction(self):
        for goos in ("linux", "darwin", "windows"):
            with self.subTest(goos=goos), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                payload = root / f"warmor-1.2.3-{goos}-amd64"
                payload.mkdir()
                name = "warmor-compile.exe" if goos == "windows" else "warmor-compile"
                (payload / name).write_bytes(b"binary\x00contents")
                (payload / "LICENSE").write_text("license\n")
                archive = packager.package(payload, 1700000000, goos)
                first = archive.read_bytes()
                os.utime(payload / name, (1800000000, 1800000000))
                packager.package(payload, 1700000000, goos)
                self.assertEqual(first, archive.read_bytes())
                extractor.extract(root, root / "extracted")
                extracted = root / "extracted" / payload.name
                self.assertEqual((extracted / name).read_bytes(), b"binary\x00contents")
                self.assertTrue((extracted / name).stat().st_mode & 0o111)
                for line in (extracted / "SHA256SUMS").read_text().splitlines():
                    checksum, filename = line.split("  ", 1)
                    self.assertEqual(checksum, hashlib.sha256((extracted / filename).read_bytes()).hexdigest())

    def test_archive_rejects_symlink_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "link").symlink_to("missing")
            with self.assertRaises(ValueError):
                packager.package(root, 1700000000, "linux")

    def test_extraction_rejects_tar_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with tarfile.open(root / "bad.tar.gz", "w:gz") as out:
                info = tarfile.TarInfo("../escape")
                info.size = 3
                out.addfile(info, io.BytesIO(b"bad"))
            with self.assertRaises(ValueError):
                extractor.extract(root, root / "out")
            self.assertFalse((root / "escape").exists())

    def test_extraction_rejects_zip_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with zipfile.ZipFile(root / "bad.zip", "w") as out:
                info = zipfile.ZipInfo("link")
                info.create_system = 3
                info.external_attr = 0o120777 << 16
                out.writestr(info, "../../elsewhere")
            with self.assertRaises(ValueError):
                extractor.extract(root, root / "out")


class WorkflowTests(unittest.TestCase):
    def test_all_owned_external_actions_are_immutable(self):
        for filename in ("release.yml", "binaries.yml", "release-image.yml", "macos-ci.yml",
                         "lsm-test.yml", "enforcement-outcomes.yml", "ima-kernel.yml",
                         "daemon-outcome-vm.yml", "supervised-host-outcomes.yml"):
            text = (ROOT / ".github/workflows" / filename).read_text()
            for action in re.findall(r"(?m)^\s+(?:- )?uses: (\S+)", text):
                if action.startswith("./"):
                    continue
                self.assertRegex(action, r"^[^@]+@[0-9a-f]{40}$")

    def test_only_one_publisher_and_all_gates_required(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        binaries = (ROOT / ".github/workflows/binaries.yml").read_text()
        self.assertNotIn("push:", binaries)
        self.assertNotIn("contents: write", binaries)
        self.assertNotIn("value=latest", workflow)
        self.assertNotIn("branches:", workflow)
        self.assertIn("--source-digest", workflow)
        self.assertIn("--signer-workflow", workflow)
        self.assertIn("--source-ref", workflow)
        self.assertNotIn("pull_request_target", workflow)
        self.assertNotIn("actions/download-artifact@", workflow)
        self.assertIn("ARTIFACT_RECEIPTS: ${{ needs.images.outputs.receipts }}", workflow)
        self.assertIn("toJSON(needs.chart.outputs)", workflow)
        self.assertIn("toJSON(needs.publish-images.outputs)", workflow)
        self.assertLess(workflow.index("python3 scripts/release-artifacts.py verified-downloads"), workflow.index("subject-path: release/*"))
        self.assertIn('bash scripts/release-check-ref.sh tag\n          helm push', workflow)
        self.assertIn('bash scripts/release-check-ref.sh tag\n          gh release create', workflow)

    def test_linux_amd64_vm_tests_the_only_archive_uploaded(self):
        workflow = (ROOT / ".github/workflows/binaries.yml").read_text()
        self.assertNotIn("continue-on-error:", workflow)
        build, vm, upload = [workflow.index(step) for step in (
            "id: archive", "- name: Run standalone daemon outcomes", "id: upload",
        )]
        self.assertLess(build, vm)
        self.assertLess(vm, upload)
        self.assertIn('echo "path=$archive" >> "$GITHUB_OUTPUT"', workflow[build:vm])
        self.assertIn("if: inputs.goos == 'linux' && inputs.goarch == 'amd64'\n", workflow[vm:])
        self.assertIn("RELEASE_ARCHIVE_PATH: ${{ steps.archive.outputs.path }}", workflow[vm:upload])
        self.assertIn('run: bash tests/integration/run-outcomes.sh --release-archive "$RELEASE_ARCHIVE_PATH"',
                      workflow[vm:upload])
        self.assertIn("path: ${{ steps.archive.outputs.path }}\n", workflow[upload:])
        self.assertNotIn("if:", workflow[upload:])

    def test_scheduled_and_all_pr_validation_cannot_publish(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        triggers = workflow.split("permissions:", 1)[0]
        self.assertIn("  pull_request: {}", triggers)
        self.assertIn("  schedule:\n    - cron:", triggers)
        self.assertNotIn("paths:", triggers)
        self.assertNotIn("paths-ignore:", triggers)
        self.assertNotIn("pull_request_target", workflow)
        self.assertIn("permissions:\n  contents: read", workflow)
        jobs = dict(re.findall(r"(?ms)^  ([a-z][a-z0-9-]*):\n(.*?)(?=^  [a-z][a-z0-9-]*:|\Z)", workflow.split("\njobs:\n", 1)[1]))
        publishers = {name for name, body in jobs.items() if re.search(r"(?m)^      \S+: write$", body)}
        self.assertEqual(publishers, {"publish-images", "publish"})
        linux_gates = {
            "linux-lsm": "lsm-test.yml",
            "linux-daemon-outcomes": "enforcement-outcomes.yml",
            "linux-host-outcomes": "supervised-host-outcomes.yml",
        }
        tag_only = "    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')\n"
        for name, filename in linux_gates.items():
            self.assertIn(tag_only, jobs[name])
            self.assertIn("    needs: metadata\n", jobs[name])
            self.assertIn(f"    uses: ./.github/workflows/{filename}\n", jobs[name])
            self.assertNotIn("secrets: inherit", jobs[name])
        for filename in (*linux_gates.values(), "ima-kernel.yml", "daemon-outcome-vm.yml"):
            text = (ROOT / ".github/workflows" / filename).read_text()
            self.assertIn("\n  workflow_call:", text)
            self.assertIn("\npermissions:\n  contents: read\n\n", text)
            self.assertNotRegex(text, r"(?m)^\s+\S+: write$")
            for checkout in re.findall(r"(?m)(^      - uses: actions/checkout@[^\n]+\n(?:        .+\n)*)", text):
                self.assertIn("ref: ${{ github.sha }}", checkout)
                self.assertIn("persist-credentials: false", checkout)
        for name in publishers:
            self.assertIn(tag_only, jobs[name])
            needs = set(re.search(r"(?m)^    needs: \[(.*)\]$", jobs[name])[1].split(", "))
            required = {"metadata", "tests", "binaries", "chart", "images", *linux_gates}
            if name == "publish":
                required.add("publish-images")
            self.assertEqual(needs, required)

    def test_security_scans_fail_closed(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        image = (ROOT / ".github/workflows/release-image.yml").read_text()
        for text in (workflow, image):
            self.assertNotIn("continue-on-error:", text)
            for line in text.splitlines():
                if re.search(r"\b(trivy|govulncheck)\b", line):
                    self.assertNotIn("||", line)
        self.assertIn("go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...", workflow)
        self.assertIn("trivy fs --scanners vuln --pkg-types library --severity HIGH,CRITICAL", workflow)
        self.assertIn("--ignore-unfixed --exit-code 1 --timeout 10m policies/", workflow)
        self.assertIn('trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --timeout 10m "$IMAGE"', image)

    def test_macos_daemon_is_explicitly_omitted(self):
        text = (ROOT / "scripts/release-build.sh").read_text()
        self.assertIn('if [[ "$GOOS" != darwin ]]; then tools+=(warmor-daemon); fi', text)
        macos = (ROOT / ".github/workflows/macos-ci.yml").read_text()
        self.assertNotIn("go test -race", macos)
        self.assertIn("**No — tools only**", (ROOT / "docs/RELEASE_SUPPORT.md").read_text())

    def test_rebuild_refuses_stale_payload_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "dist/warmor-1.2.3-darwin-arm64"
            output.mkdir(parents=True)
            (output / "warmor-daemon").write_text("old nonfunctional daemon")
            env = dict(isolated_git_environment(), VERSION="1.2.3", GOOS="darwin", GOARCH="arm64")
            result = subprocess.run(["bash", str(ROOT / "scripts/release-build.sh")], cwd=root, env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"release output already exists", result.stderr)

    def test_pinned_multiplatform_base_images_and_reproducible_flags(self):
        dockerfile = (ROOT / "deploy/Dockerfile").read_text()
        for image in re.findall(r"(?m)^FROM (\S+)", dockerfile):
            if image == "rust-base":
                continue
            self.assertRegex(image, r"@sha256:[0-9a-f]{64}$")
        self.assertIn("-trimpath -buildvcs=false", dockerfile)
        self.assertIn("CARGO_NET_OFFLINE=true", dockerfile)
        self.assertIn("GOTOOLCHAIN=local", dockerfile)

    def test_daemon_image_host_is_same_stage_root_physical_path_not_opted_in(self):
        text = (ROOT / "deploy/Dockerfile").read_text()
        builder = text.split(" AS builder\n", 1)[1].split("\nFROM ", 1)[0]
        self.assertIn("./cmd/warmor-policy-host", builder)
        self.assertIn("sha256sum /warmor-policy-host > /POLICY_HOST_SHA256SUMS", builder)
        daemon = text.split(" AS daemon\n", 1)[1]
        self.assertIn("COPY --from=builder --chown=0:0 --chmod=0755 /warmor-policy-host /usr/local/libexec/warmor-policy-host", daemon)
        self.assertIn("/usr/share/warmor/POLICY_HOST_SHA256SUMS", daemon)
        self.assertNotIn("experimental-supervised-policy-host", daemon)
        self.assertNotIn("PRIVATE KEY", text)

    def test_controller_inherits_exact_debian_security_package_fixes(self):
        dockerfile = (ROOT / "deploy/Dockerfile").read_text()
        rust_base = dockerfile.split(" AS rust-base\n", 1)[1].split("\nFROM ", 1)[0]
        self.assertIn("--no-install-recommends --only-upgrade --no-remove", rust_base)
        for package, version in (("libc6", "2.41-12+deb13u6"),
                                 ("libc-bin", "2.41-12+deb13u6"),
                                 ("libc6-dev", "2.41-12+deb13u6"),
                                 ("libc-dev-bin", "2.41-12+deb13u6"),
                                 ("linux-libc-dev", "6.12.122-1"),
                                 ("passwd", "1:4.17.5-0+deb13u1"),
                                 ("login.defs", "1:4.17.5-0+deb13u1"),
                                 ("zlib1g", "1:1.3.dfsg+really1.3.1-1+deb13u1"),
                                 ("libzstd1", "1.5.7+dfsg-1+deb13u1"),
                                 ("libssl3t64", "3.5.10-1~deb13u1"),
                                 ("openssl", "3.5.10-1~deb13u1"),
                                 ("openssl-provider-legacy", "3.5.10-1~deb13u1")):
            self.assertIn(f"{package}={version}", rust_base)
            self.assertIn(f"dpkg-query -W -f='${{Version}}' {package})\" = '{version}'", rust_base)
        self.assertIn("RUN rustup target add wasm32-unknown-unknown", rust_base)
        self.assertIn("FROM rust-base AS controller", dockerfile)
        self.assertNotIn("--allow-unauthenticated", dockerfile)
        self.assertNotIn("--allow-downgrades", dockerfile)


class ArtifactTransferTests(unittest.TestCase):
    @staticmethod
    def archive(path, contents):
        with zipfile.ZipFile(path, "w") as out:
            for name, data in contents.items():
                out.writestr(name, data)
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def test_producer_id_is_used_and_digest_verified_before_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "payload.zip"
            digest = self.archive(archive, {"binary.tar.gz": b"tested"})
            receipts = [{"name": "binaries-linux-amd64", "id": "123", "digest": digest}]
            calls = []
            def fetch(identity, destination):
                calls.append(identity)
                shutil.copyfile(archive, destination)
            artifacts.download(receipts, root / "out", "owner/repo", fetch)
            self.assertEqual(calls, ["123"])
            self.assertEqual((root / "out/binaries-linux-amd64/binary.tar.gz").read_bytes(), b"tested")

    def test_replaced_payload_and_self_consistent_checksums_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "payload.zip"
            expected = self.archive(archive, {"image.tar": b"tested", "IMAGE_SHA256SUMS": b"old checksums"})
            # An attacker updates the payload AND all self-reported metadata.
            changed = b"replaced"
            self.archive(archive, {"image.tar": changed, "IMAGE_SHA256SUMS": hashlib.sha256(changed).hexdigest().encode()})
            receipts = [{"name": "image-daemon-amd64", "id": "123", "digest": expected}]
            with self.assertRaisesRegex(ValueError, "differs from producer"):
                artifacts.download(receipts, root / "out", "owner/repo", lambda identity, dest: shutil.copyfile(archive, dest))
            self.assertFalse((root / "out").exists())

    def test_missing_duplicate_and_malformed_receipts_rejected(self):
        good = {"name": "chart", "id": "123", "digest": "a" * 64}
        for receipts in ([], [good, good], [dict(good, id="")], [dict(good, digest="")], [dict(good, digest="sha256:bad")]):
            with self.subTest(receipts=receipts), self.assertRaises(ValueError):
                artifacts.validate_receipts(receipts)

    def test_partial_transfer_does_not_publish_any_verified_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "payload.zip"
            digest = self.archive(archive, {"chart.tgz": b"tested"})
            receipts = [{"name": "first", "id": "123", "digest": digest},
                        {"name": "second", "id": "456", "digest": "0" * 64}]
            with self.assertRaises(ValueError):
                artifacts.download(receipts, root / "out", "owner/repo", lambda identity, dest: shutil.copyfile(archive, dest))
            self.assertFalse((root / "out").exists())

    def test_even_correctly_hashed_zip_cannot_escape_verified_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "payload.zip"
            digest = self.archive(archive, {"../escape": b"bad"})
            with self.assertRaises(ValueError):
                artifacts.verify_and_extract(archive, digest, root / "out")
            self.assertFalse((root / "out").exists())
            self.assertFalse((root / "escape").exists())

    def test_collector_requires_successful_direct_producer_outputs(self):
        good = {"name": "chart", "id": "123", "digest": "a" * 64}
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            for result in ("failure", "skipped", "success"):
                env = dict(isolated_git_environment(), GITHUB_OUTPUT=str(output), PRODUCERS=json.dumps({"chart": {"result": result, "outputs": good}}))
                run = subprocess.run([sys.executable, str(ROOT / "scripts/release-receipts.py")], env=env, capture_output=True)
                if result != "success":
                    self.assertNotEqual(run.returncode, 0)
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(run.returncode, 0, run.stderr.decode())
                    self.assertEqual(json.loads(output.read_text().removeprefix("receipts=")), [good])


def isolated_git_environment(source=None):
    """Never let a caller redirect fixture Git commands into its checkout."""
    env = {key: value for key, value in (os.environ if source is None else source).items()
           if not key.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_SYSTEM=os.devnull,
               GIT_CONFIG_GLOBAL=os.devnull, GIT_ATTR_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="file")
    return env


class RefRepository:
    """Own all repository/config/ref/remote writes inside a fresh private temp."""

    def __init__(self):
        if not shutil.which("git"):
            raise RuntimeError("release ref isolation tests require Git")
        self.tmp = tempfile.TemporaryDirectory(prefix="warmor-release-ref-")
        self.base = Path(self.tmp.name).resolve()
        self.root = self.base / "repo"
        self.root.mkdir(mode=0o700)
        self.env = isolated_git_environment()
        self.template = self.base / "empty-template"
        self.template.mkdir(mode=0o700)
        if (self.base.is_symlink() or not self.base.is_dir()
                or self.root.resolve() != self.base / "repo"
                or (self.root / ".git").exists()):
            raise RuntimeError("release fixture init requires a fresh owned directory")
        self._run("init", "-q", "--template=" + str(self.template), str(self.root))
        self.assert_owned()

    def close(self):
        self.tmp.cleanup()

    def _run(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root,
                                       env=self.env, text=True, stderr=subprocess.PIPE)

    def assert_owned(self):
        # cwd alone is not a boundary: .git files/symlinks, common-dir links,
        # config worktree redirection and ambient GIT_* can override it.
        gitdir = self.root / ".git"
        if not self.base.is_dir() or self.base.is_symlink():
            raise RuntimeError("release fixture root is not test-owned")
        if (self.root.resolve() != self.base / "repo" or self.root.is_symlink()
                or gitdir.is_symlink() or not gitdir.is_dir()
                or (gitdir / "commondir").exists()):
            raise RuntimeError("release fixture repository is not test-owned")
        config = gitdir / "config"
        if config.is_symlink() or not config.is_file() or config.stat().st_nlink != 1:
            raise RuntimeError("release fixture config is not test-owned")
        actual = Path(self._run("rev-parse", "--absolute-git-dir").strip()).resolve()
        common = Path(self._run("rev-parse", "--path-format=absolute", "--git-common-dir").strip()).resolve()
        worktree = Path(self._run("rev-parse", "--show-toplevel").strip()).resolve()
        if actual != gitdir or common != gitdir or worktree != self.root:
            raise RuntimeError("release fixture Git escaped its private temporary repository")

    def init_remote(self):
        self.assert_owned()
        remote = self.base / "remote.git"
        if remote.exists() or remote.is_symlink():
            raise RuntimeError("release fixture remote must be new and test-owned")
        self._run("init", "--bare", "-q", "--template=" + str(self.template), str(remote))
        if remote.is_symlink() or (remote / "commondir").exists():
            raise RuntimeError("release fixture remote is not test-owned")
        if (Path(self._run("--git-dir=" + str(remote), "rev-parse", "--absolute-git-dir").strip()).resolve() != remote
                or Path(self._run("--git-dir=" + str(remote), "rev-parse", "--path-format=absolute", "--git-common-dir").strip()).resolve() != remote):
            raise RuntimeError("release fixture remote escaped its temporary directory")
        self.git("remote", "add", "origin", str(remote))

    def git(self, *args):
        self.assert_owned()
        if not args or args[0].startswith("-") or args[0] == "init":
            raise RuntimeError("fixture Git options/init must not override repository ownership")
        if args[0] in ("push", "ls-remote"):
            # Even a poisoned fixture config may not send writes to a real remote.
            expected = str(self.base / "remote.git")
            remote = Path(expected)
            if remote.is_symlink() or not remote.is_dir() or (remote / "commondir").exists():
                raise RuntimeError("release fixture remote is not test-owned")
            for mode in ([], ["--push"]):
                urls = self._run("remote", "get-url", *mode, "--all", "origin").splitlines()
                if urls != [expected]:
                    raise RuntimeError("release fixture remote is not test-owned")
        return self._run(*args)

    def check(self, mode, sha):
        self.assert_owned()
        if mode == "tag":
            # Verify the script's read-only remote lookup uses the owned remote too.
            self.git("ls-remote", "origin", "refs/tags/v1.2.3")
        env = dict(self.env, GITHUB_SHA=sha, GITHUB_REF="refs/tags/v1.2.3")
        return subprocess.run(["bash", str(ROOT / "scripts/release-check-ref.sh"), mode],
                              cwd=self.root, env=env, capture_output=True)


class RefTests(unittest.TestCase):
    def setUp(self):
        self.repository = RefRepository()
        self.addCleanup(self.repository.close)
        self.root = self.repository.root
        self.git("config", "user.email", "release-test@example.invalid")
        self.git("config", "user.name", "Release test")
        self.git("commit", "--allow-empty", "-qm", "tested")
        self.sha = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        return self.repository.git(*args)

    def check(self, mode):
        return self.repository.check(mode, self.sha)

    def test_branch_full_ref_match_rejects_embedded_origin_main(self):
        for ref in ("refs/remotes/origin/feature/origin/main", "refs/remotes/origin/feature/origin/release-1", "refs/remotes/other/main"):
            self.git("update-ref", ref, self.sha)
        self.assertNotEqual(self.check("branch").returncode, 0)
        self.git("update-ref", "refs/remotes/origin/main", self.sha)
        self.assertEqual(self.check("branch").returncode, 0)
        self.git("update-ref", "-d", "refs/remotes/origin/main")
        self.git("update-ref", "refs/remotes/origin/release-1", self.sha)
        self.assertEqual(self.check("branch").returncode, 0)

    def test_lightweight_and_annotated_remote_tag_move_or_delete_rejected(self):
        self.repository.init_remote()
        for annotated in (False, True):
            with self.subTest(annotated=annotated):
                self.git("tag", "-f", *( ["-a", "-m", "release"] if annotated else []), "v1.2.3", self.sha)
                self.git("push", "-qf", "origin", "refs/tags/v1.2.3")
                self.assertEqual(self.check("tag").returncode, 0)
                self.git("commit", "--allow-empty", "-qm", "different")
                self.git("tag", "-f", *( ["-a", "-m", "moved"] if annotated else []), "v1.2.3")
                self.git("push", "-qf", "origin", "refs/tags/v1.2.3")
                self.assertNotEqual(self.check("tag").returncode, 0)
                self.git("push", "-q", "origin", ":refs/tags/v1.2.3")
                self.assertNotEqual(self.check("tag").returncode, 0)


class GitIsolationTests(unittest.TestCase):
    def test_environment_removes_all_ambient_git_controls(self):
        env = isolated_git_environment({
            "PATH": "/test-path", "GIT_DIR": "/not-owned", "GIT_WORK_TREE": "/not-owned",
            "GIT_COMMON_DIR": "/not-owned", "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.worktree", "GIT_CONFIG_VALUE_0": "/not-owned",
            "GIT_CONFIG_PARAMETERS": "'core.worktree=/not-owned'",
            "GIT_OBJECT_DIRECTORY": "/not-owned", "GIT_ALTERNATE_OBJECT_DIRECTORIES": "/not-owned",
            "GIT_EXEC_PATH": "/not-owned", "GIT_SSH_COMMAND": "must-not-execute",
        })
        self.assertEqual(env["PATH"], "/test-path")
        self.assertEqual({key: value for key, value in env.items() if key.startswith("GIT_")}, {
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": os.devnull,
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_ATTR_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "file",
        })

    def test_ref_fixtures_ignore_hostile_ambient_git_without_touching_sentinel(self):
        sentinel = RefRepository()
        self.addCleanup(sentinel.close)
        sentinel.git("config", "user.name", "Sentinel owner")
        sentinel.git("config", "user.email", "sentinel@example.invalid")
        sentinel.git("commit", "--allow-empty", "-qm", "sentinel")
        sha = sentinel.git("rev-parse", "HEAD").strip()
        sentinel.git("update-ref", "refs/remotes/origin/main", sha)

        def snapshot():
            return {str(path.relative_to(sentinel.root)): path.read_bytes()
                    for path in sentinel.root.rglob("*") if path.is_file()}

        before = snapshot()
        hostile = {
            "GIT_DIR": str(sentinel.root / ".git"),
            "GIT_COMMON_DIR": str(sentinel.root / ".git"),
            "GIT_WORK_TREE": str(sentinel.root),
            "GIT_INDEX_FILE": str(sentinel.root / ".git" / "index"),
            "GIT_CONFIG": str(sentinel.root / ".git" / "config"),
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.worktree",
            "GIT_CONFIG_VALUE_0": str(sentinel.root),
            "GIT_CONFIG_PARAMETERS": "'core.worktree=" + str(sentinel.root) + "'",
            "GIT_AUTHOR_NAME": "Hostile ambient author",
            "GIT_AUTHOR_EMAIL": "hostile@example.invalid",
            "GIT_CONFIG_GLOBAL": str(sentinel.root / ".git" / "config"),
            "GIT_CONFIG_SYSTEM": str(sentinel.root / ".git" / "config"),
        }
        with mock.patch.dict(os.environ, hostile):
            result = unittest.TestResult()
            unittest.defaultTestLoader.loadTestsFromTestCase(RefTests).run(result)
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)
        self.assertEqual(snapshot(), before, "fixture touched the external sentinel Git repository")

    def test_ref_fixture_refuses_repository_redirection_before_mutation(self):
        owned = RefRepository()
        sentinel = RefRepository()
        self.addCleanup(owned.close)
        self.addCleanup(sentinel.close)
        before = (sentinel.root / ".git" / "config").read_bytes()
        original = owned.root / ".git"
        original.rename(owned.root / "retained.git")
        original.write_text("gitdir: " + str(sentinel.root / ".git") + "\n")
        with self.assertRaisesRegex(RuntimeError, "not test-owned"):
            owned.git("config", "user.name", "must not write")
        self.assertEqual((sentinel.root / ".git" / "config").read_bytes(), before)

    def test_ref_fixture_refuses_common_dir_before_mutation(self):
        owned = RefRepository()
        sentinel = RefRepository()
        self.addCleanup(owned.close)
        self.addCleanup(sentinel.close)
        before = (sentinel.root / ".git" / "config").read_bytes()
        (owned.root / ".git" / "commondir").write_text(str(sentinel.root / ".git") + "\n")
        with self.assertRaisesRegex(RuntimeError, "not test-owned"):
            owned.git("config", "user.name", "must not write")
        self.assertEqual((sentinel.root / ".git" / "config").read_bytes(), before)


@unittest.skipUnless(shutil.which("helm"), "helm required for packaged chart regression")
class ChartTests(unittest.TestCase):
    def test_packaged_chart_uses_release_version_not_source_defaults(self):
        for version in ("9.8.7", "9.8.7-rc.1", "0.0.0-ci." + "a" * 40):
            with self.subTest(version=version):
                self.check_packaged_chart(version)

    def check_packaged_chart(self, version):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "deploy/helm").mkdir(parents=True)
            shutil.copytree(ROOT / "deploy/helm/warmor", root / "deploy/helm/warmor")
            chart_root = root / "deploy/helm/warmor"

            def snapshot():
                return {path.relative_to(chart_root): path.read_bytes() for path in chart_root.rglob("*") if path.is_file()}

            source = snapshot()
            env = dict(isolated_git_environment(), VERSION=version, IMAGE_REPOSITORY="ghcr.io/example/warmor")
            subprocess.run(["bash", str(ROOT / "scripts/release-chart.sh")], cwd=root, env=env, check=True, capture_output=True)
            archive = root / f"dist/warmor-{version}.tgz"
            with tarfile.open(archive) as stream:
                chart = stream.extractfile("warmor/Chart.yaml").read().decode()
                values = stream.extractfile("warmor/values.yaml").read().decode()
            self.assertRegex(chart, rf"(?m)^version: {re.escape(version)}$")
            self.assertIn(f"appVersion: {version}", chart)
            self.assertEqual(values.count(f'tag: "{version}"'), 3)
            self.assertNotIn('tag: "latest"', values)
            self.assertEqual(source, snapshot())


if __name__ == "__main__":
    unittest.main()
