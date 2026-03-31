from __future__ import annotations

import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from pykeepass import PyKeePass, create_database

from .config import Config
from .utils import die, ensure_private_dir, prompt_password, run_editor


class Client:
    def __init__(self, config: Config):
        self.config = config

    def _send(self, payload: dict) -> dict:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(3.0)
            sock.connect(self.config.socket_path)
            sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            data = b""
            while not data.endswith(b"\n"):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        if not data:
            raise RuntimeError("No response from kex daemon")
        return json.loads(data.decode("utf-8"))

    def status(self) -> bool:
        try:
            response = self._send({"command": "ping"})
            return bool(response.get("ok"))
        except (OSError, RuntimeError, json.JSONDecodeError, socket.timeout):
            return False

    def _ask_password(self, prompt: str = "KeePass master password:") -> str:
        return prompt_password(prompt, prompt_mode=self.config.prompt_mode, details=self.config.database)

    def _launcher_cmd(self) -> list[str]:
        launcher = shutil.which("kex")
        if launcher:
            return [launcher]
        argv0 = sys.argv[0] if sys.argv else ""
        if argv0:
            return [os.path.realpath(argv0)]
        return [sys.executable, "-m", "kex"]

    def unlock(self) -> None:
        if self.status():
            return
        if not os.path.exists(self.config.database):
            die(f"database does not exist: {self.config.database}")
        password = self._ask_password("Unlock KeePass database")
        try:
            PyKeePass(self.config.database, password=password)
        except Exception as exc:
            die(f"could not open database: {exc}")

        ensure_private_dir(self.config.socket_dir)
        ensure_private_dir(str(Path(self.config.log_path).parent))
        try:
            os.unlink(self.config.socket_path)
        except FileNotFoundError:
            pass
        cmd = self._launcher_cmd()
        config_override = os.environ.get("KEX_CONFIG_PATH") or os.environ.get("KEX_CONFIG")
        if config_override:
            cmd += ["--config", config_override]
        cmd += ["daemon"]
        with open(self.config.log_path, "ab") as log_file:
            proc = subprocess.Popen(
                cmd,
                env=os.environ.copy(),
                stdin=subprocess.PIPE,
                stdout=log_file,
                stderr=log_file,
                start_new_session=True,
                text=True,
            )
            assert proc.stdin is not None
            proc.stdin.write(password)
            proc.stdin.close()

        deadline = time.time() + 5.0
        while time.time() < deadline:
            if self.status():
                return
            ret = proc.poll()
            if ret is not None:
                break
            time.sleep(0.1)

        ret = proc.poll()
        log_tail = ""
        try:
            with open(self.config.log_path, "rb") as f:
                tail = f.read()[-4000:]
            if tail:
                log_tail = tail.decode("utf-8", errors="replace").strip()
        except FileNotFoundError:
            pass
        if ret is not None:
            msg = f"session daemon exited with status {ret}"
        else:
            msg = "timed out waiting for session daemon"
        if log_tail:
            msg += f"\n\nLast daemon log output:\n{log_tail}"
        die(msg)

    def ensure_unlocked(self) -> None:
        if not self.status():
            self.unlock()
        if not self.status():
            die("failed to unlock database")

    def lock(self) -> None:
        if self.status():
            try:
                self._send({"command": "lock"})
            except Exception:
                pass
        for path in (self.config.socket_path, self.config.log_path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except IsADirectoryError:
                pass

    def list(self) -> list[str]:
        self.ensure_unlocked()
        response = self._send({"command": "list"})
        if not response.get("ok"):
            die(response.get("error", "list failed"))
        return list(response["items"])

    def get(self, label: str) -> bytes:
        self.ensure_unlocked()
        response = self._send({"command": "get", "label": label})
        if not response.get("ok"):
            die(response.get("error", "get failed"))
        return base64.b64decode(response["data_b64"])

    def get_text(self, label: str) -> str:
        self.ensure_unlocked()
        response = self._send({"command": "get_text", "label": label})
        if not response.get("ok"):
            die(response.get("error", "get-text failed"))
        return str(response["text"])

    def init_db(self) -> None:
        db = self.config.database
        if os.path.exists(db):
            die(f"database already exists: {db}")
        ensure_private_dir(str(Path(db).parent))
        pw1 = self._ask_password("New KeePass master password")
        pw2 = self._ask_password("Confirm KeePass master password")
        if pw1 != pw2:
            die("passwords do not match")
        kp = create_database(db, password=pw1)
        kp.save()

    def _edit_secret_text(self) -> bytes:
        with tempfile.NamedTemporaryFile(prefix="kex-", suffix=".secret", delete=False) as tmp:
            tmp_path = tmp.name
        try:
            result = run_editor(tmp_path)
            if result != 0:
                die(f"editor exited with status {result}")
            with open(tmp_path, "rb") as f:
                return f.read()
        finally:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass

    def add(self, label: str, file_path: str | None) -> None:
        self.ensure_unlocked()
        if file_path is None or file_path == "-":
            data = self._edit_secret_text()
            password_field = data.decode("utf-8", errors="ignore")
        else:
            with open(file_path, "rb") as f:
                data = f.read()
            password_field = ""
        response = self._send(
            {
                "command": "add",
                "label": label,
                "password": password_field,
                "data_b64": base64.b64encode(data).decode("ascii"),
            }
        )
        if not response.get("ok"):
            die(response.get("error", "add failed"))

    def delete(self, label: str) -> None:
        self.ensure_unlocked()
        response = self._send({"command": "delete", "label": label})
        if not response.get("ok"):
            die(response.get("error", "delete failed"))

    def ssh_pack(self, private_key: str, *, public_key: str | None = None, name: str | None = None) -> None:
        self.ensure_unlocked()
        private_path = Path(private_key).expanduser()
        if not private_path.exists():
            die(f"private key does not exist: {private_path}")
        if public_key is None:
            candidate = private_path.with_name(private_path.name + ".pub")
            public_path = candidate if candidate.exists() else None
        else:
            public_path = Path(public_key).expanduser()
            if not public_path.exists():
                die(f"public key does not exist: {public_path}")
        entry_name = name or private_path.name
        private_data = private_path.read_bytes()
        public_data = public_path.read_bytes() if public_path is not None else None
        response = self._send(
            {
                "command": "ssh_pack",
                "name": entry_name,
                "private_name": private_path.name,
                "private_data_b64": base64.b64encode(private_data).decode("ascii"),
                "public_name": public_path.name if public_path is not None else None,
                "public_data_b64": base64.b64encode(public_data).decode("ascii") if public_data is not None else None,
            }
        )
        if not response.get("ok"):
            die(response.get("error", "ssh-pack failed"))

    def ssh_unpack(self, name: str, *, dest_dir: str | None = None, force: bool = False) -> list[str]:
        self.ensure_unlocked()
        response = self._send({"command": "ssh_get", "name": name})
        if not response.get("ok"):
            die(response.get("error", "ssh-unpack failed"))
        dest_root = Path(dest_dir).expanduser() if dest_dir else (Path.home() / ".ssh")
        ensure_private_dir(str(dest_root))
        written: list[str] = []
        private_path = dest_root / response["private_name"]
        if private_path.exists() and not force:
            die(f"destination already exists: {private_path}; pass --force to overwrite")
        private_path.write_bytes(base64.b64decode(response["private_data_b64"]))
        os.chmod(private_path, 0o600)
        written.append(str(private_path))
        public_name = response.get("public_name")
        public_b64 = response.get("public_data_b64")
        if public_name and public_b64:
            public_path = dest_root / public_name
            if public_path.exists() and not force:
                die(f"destination already exists: {public_path}; pass --force to overwrite")
            public_path.write_bytes(base64.b64decode(public_b64))
            os.chmod(public_path, 0o644)
            written.append(str(public_path))
        return written

    def ssh_remove(self, name: str, *, dest_dir: str | None = None, missing_ok: bool = False) -> None:
        self.ensure_unlocked()
        response = self._send({"command": "ssh_get", "name": name})
        if not response.get("ok"):
            die(response.get("error", "ssh-remove failed"))
        dest_root = Path(dest_dir).expanduser() if dest_dir else (Path.home() / ".ssh")
        paths = [dest_root / response["private_name"]]
        if response.get("public_name"):
            paths.append(dest_root / response["public_name"])
        missing: list[str] = []
        for path in paths:
            try:
                path.unlink()
            except FileNotFoundError:
                missing.append(str(path))
        if missing and not missing_ok:
            die("missing installed SSH files: " + ", ".join(missing))
