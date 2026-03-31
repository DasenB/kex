#!/usr/bin/env python3
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def run(cmd: list[str], *, cwd: Path, env: dict[str, str], input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        input=input_text,
        text=True,
        capture_output=True,
    )


class Tester:
    def __init__(self, kex_bin: str):
        self.kex_bin = kex_bin
        self.total = 0
        self.failed = 0

    def stage(self, name: str, func):
        self.total += 1
        print(f"[{self.total}] {name}")
        try:
            func()
        except AssertionError as exc:
            self.failed += 1
            print("  FAIL")
            print(str(exc))
        except Exception as exc:
            self.failed += 1
            print("  FAIL")
            print(f"  unexpected error: {exc}")
        else:
            print("  OK")

    def summary(self):
        print()
        print(f"Summary: {self.total - self.failed}/{self.total} stages passed")
        if self.failed:
            raise SystemExit(1)


def assert_eq(expected: str, actual: str, message: str):
    if expected != actual:
        raise AssertionError(f"  expected: [{expected}]\n  actual:   [{actual}]\n  {message}")


def assert_true(value: bool, message: str, *, expected: str = "true", actual: str | None = None):
    if not value:
        raise AssertionError(f"  expected: [{expected}]\n  actual:   [{actual if actual is not None else value}]\n  {message}")


def main() -> None:
    kex_bin = os.environ.get("KEX_BIN", "kex")
    tester = Tester(kex_bin)

    tmp = Path(tempfile.mkdtemp(prefix="kex-tests-"))
    repo = tmp / "repo"
    state = tmp / "state"
    repo.mkdir()
    state.mkdir()

    (repo / ".kex.toml").write_text('database = "./secrets.kdbx"\n', encoding="utf-8")
    config = tmp / "config.toml"
    config.write_text(
        'session_timeout = 60\n'
        'prompt_mode = "tty"\n'
        f'state_dir = "{state}"\n',
        encoding="utf-8",
    )

    ssh_home = tmp / "home"
    ssh_home.mkdir()

    env = os.environ.copy()
    env["KEX_CONFIG_PATH"] = str(config)
    env["KEX_PASSWORD"] = "test-master-password"
    env["EDITOR"] = "true"
    env["HOME"] = str(ssh_home)

    text_file = tmp / "demo.txt"
    text_file.write_text("hello from test", encoding="utf-8")
    bin_file = tmp / "demo.bin"
    bin_file.write_bytes(b"\x00\x01\x02demo-binary")
    ssh_private = tmp / "id_test"
    ssh_private.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nfake-private\n-----END OPENSSH PRIVATE KEY-----\n", encoding="utf-8")
    ssh_public = tmp / "id_test.pub"
    ssh_public.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEKEY test@example\n", encoding="utf-8")

    def cleanup_session():
        run([kex_bin, "lock"], cwd=repo, env=env)
        shutil.rmtree(state, ignore_errors=True)
        state.mkdir(exist_ok=True)

    try:
        tester.stage("resolve finds repo-local database", lambda: assert_eq(
            str((repo / "secrets.kdbx").resolve()),
            run([kex_bin, "resolve"], cwd=repo, env=env).stdout.strip(),
            "resolve should return the repo database path",
        ))

        tester.stage("init creates the database", lambda: (
            run([kex_bin, "init"], cwd=repo, env=env),
            assert_true((repo / "secrets.kdbx").exists(), "database file should exist", actual="missing"),
        ))

        tester.stage("status starts locked", lambda: assert_eq(
            "locked",
            run([kex_bin, "status"], cwd=repo, env=env).stdout.strip(),
            "status before any unlock",
        ))

        tester.stage("list implicitly unlocks and starts empty", lambda: assert_eq(
            "",
            run([kex_bin, "list"], cwd=repo, env=env).stdout.strip(),
            "fresh database should have no entries",
        ))

        tester.stage("add text secret", lambda: (
            run([kex_bin, "add", "demo-text", str(text_file)], cwd=repo, env=env),
            assert_true("demo-text" in run([kex_bin, "list"], cwd=repo, env=env).stdout.splitlines(), "demo-text should be listed"),
        ))

        tester.stage("add binary secret", lambda: (
            run([kex_bin, "add", "demo-bin", str(bin_file)], cwd=repo, env=env),
            assert_true("demo-bin" in run([kex_bin, "list"], cwd=repo, env=env).stdout.splitlines(), "demo-bin should be listed"),
        ))

        tester.stage("get-text returns stored text", lambda: assert_eq(
            "hello from test",
            run([kex_bin, "get-text", "demo-text"], cwd=repo, env=env).stdout,
            "get-text should return stored text",
        ))

        def get_bin_stage():
            result = subprocess.run([kex_bin, "get", "demo-bin"], cwd=str(repo), env=env, capture_output=True)
            expected = bin_file.read_bytes()
            actual = result.stdout
            if expected != actual:
                raise AssertionError(f"  expected: [{expected!r}]\n  actual:   [{actual!r}]\n  binary payload mismatch")
        tester.stage("get returns stored binary", get_bin_stage)

        tester.stage("ssh-pack stores an SSH keypair", lambda: (
            run([kex_bin, "ssh-pack", str(ssh_private), "--public-key", str(ssh_public), "--name", "bootstrap"], cwd=repo, env=env),
            assert_true(True, "ssh-pack returned successfully"),
        ))

        def ssh_unpack_stage():
            ssh_dir = ssh_home / ".ssh"
            result = run([kex_bin, "ssh-unpack", "bootstrap"], cwd=repo, env=env)
            private_target = ssh_dir / "id_test"
            public_target = ssh_dir / "id_test.pub"
            assert_true(private_target.exists(), "private key should be written", actual="missing")
            assert_true(public_target.exists(), "public key should be written", actual="missing")
            assert_eq(ssh_private.read_text(encoding="utf-8"), private_target.read_text(encoding="utf-8"), "private key content mismatch")
            assert_eq(ssh_public.read_text(encoding="utf-8"), public_target.read_text(encoding="utf-8"), "public key content mismatch")
            assert_eq("0o600", oct(private_target.stat().st_mode & 0o777), "private key mode should be 0600")
            assert_eq("0o644", oct(public_target.stat().st_mode & 0o777), "public key mode should be 0644")
            assert_true(str(private_target) in result.stdout and str(public_target) in result.stdout, "ssh-unpack should print written file paths", actual=result.stdout.strip())
        tester.stage("ssh-unpack writes SSH files with correct permissions", ssh_unpack_stage)

        tester.stage("lock stops the session", lambda: (
            run([kex_bin, "lock"], cwd=repo, env=env),
            assert_eq("locked", run([kex_bin, "status"], cwd=repo, env=env).stdout.strip(), "status after explicit lock"),
        ))

        tester.stage("get-text implicitly unlocks after lock", lambda: assert_eq(
            "hello from test",
            run([kex_bin, "get-text", "demo-text"], cwd=repo, env=env).stdout,
            "get-text should auto-unlock when locked",
        ))

        def ssh_remove_stage():
            ssh_dir = ssh_home / ".ssh"
            run([kex_bin, "ssh-remove", "bootstrap"], cwd=repo, env=env)
            assert_true(not (ssh_dir / "id_test").exists(), "private key should be removed", actual="present")
            assert_true(not (ssh_dir / "id_test.pub").exists(), "public key should be removed", actual="present")
        tester.stage("ssh-remove removes unpacked SSH files", ssh_remove_stage)

        def delete_stage():
            run([kex_bin, "delete", "demo-bin"], cwd=repo, env=env)
            run([kex_bin, "delete", "demo-text"], cwd=repo, env=env)
            names = run([kex_bin, "list"], cwd=repo, env=env).stdout.splitlines()
            remaining = [n for n in names if n.strip()]
            assert_eq("bootstrap", "\n".join(remaining), "only the ssh key entry should remain")
        tester.stage("delete removes regular entries", delete_stage)

        tester.stage("final lock leaves status locked", lambda: (
            run([kex_bin, "lock"], cwd=repo, env=env),
            assert_eq("locked", run([kex_bin, "status"], cwd=repo, env=env).stdout.strip(), "status after final lock"),
        ))
    finally:
        try:
            cleanup_session()
        except Exception:
            pass
        shutil.rmtree(tmp, ignore_errors=True)

    tester.summary()


if __name__ == "__main__":
    main()
