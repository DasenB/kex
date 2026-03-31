from __future__ import annotations

import base64
import json
import os
import signal
import socketserver
import threading
import time
from dataclasses import dataclass

from pykeepass import PyKeePass
from pykeepass.entry import Entry
from pykeepass.exceptions import BinaryError
from pykeepass.group import Group

from .config import Config
from .utils import ensure_private_dir

SSH_GROUP_NAME = "ssh"
SSH_META_PREFIX = "kex:ssh:"


@dataclass(slots=True)
class SessionState:
    kp: PyKeePass
    last_access: float
    timeout: float


class KexRequestHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        raw = self.rfile.readline()
        if not raw:
            return
        request = json.loads(raw.decode("utf-8"))
        response = self.server.dispatch(request.get("command"), request)  # type: ignore[attr-defined]
        self.wfile.write((json.dumps(response) + "\n").encode("utf-8"))


class KexUnixServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, socket_path: str, state: SessionState):
        self.state = state
        super().__init__(socket_path, KexRequestHandler)

    def _find_entry(self, label: str) -> Entry | None:
        entry = self.state.kp.find_entries(title=label, first=True, group=self.state.kp.root_group)
        return entry if isinstance(entry, Entry) else None

    def _find_group(self, name: str, *, create: bool = False) -> Group | None:
        group = self.state.kp.find_groups(name=name, first=True, group=self.state.kp.root_group)
        if isinstance(group, Group):
            return group
        if not create:
            return None
        return self.state.kp.add_group(self.state.kp.root_group, name)

    def _find_ssh_entry(self, name: str) -> Entry | None:
        group = self._find_group(SSH_GROUP_NAME, create=False)
        if group is None:
            return None
        entry = self.state.kp.find_entries(title=name, first=True, group=group)
        return entry if isinstance(entry, Entry) else None

    def _attachment_by_name(self, entry: Entry, name: str):
        for attachment in entry.attachments:
            if getattr(attachment, "filename", None) == name or getattr(attachment, "name", None) == name:
                return attachment
        return None

    def _decode_ssh_meta(self, entry: Entry) -> dict:
        raw = entry.notes or ""
        if raw.startswith(SSH_META_PREFIX):
            try:
                return json.loads(raw[len(SSH_META_PREFIX):])
            except Exception:
                return {}
        return {}

    def _encode_ssh_meta(self, meta: dict) -> str:
        return SSH_META_PREFIX + json.dumps(meta, sort_keys=True)

    def dispatch(self, command: str, request: dict) -> dict:
        self.state.last_access = time.time()
        if command == "ping":
            return {"ok": True, "status": "ready"}
        if command == "lock":
            threading.Thread(target=self.shutdown, daemon=True).start()
            return {"ok": True}
        if command == "list":
            return {"ok": True, "items": sorted(e.title for e in self.state.kp.entries if e.title)}
        if command == "get":
            entry = self._find_entry(request["label"])
            if entry is None:
                return {"ok": False, "error": f"secret '{request['label']}' not found"}
            try:
                data = entry.attachments[0].data
            except IndexError:
                if entry.password:
                    data = entry.password.encode("utf-8")
                else:
                    return {"ok": False, "error": "entry has no attachment or password"}
            except BinaryError:
                return {"ok": False, "error": "attachment has no data"}
            return {"ok": True, "data_b64": base64.b64encode(data).decode("ascii")}
        if command == "get_text":
            entry = self._find_entry(request["label"])
            if entry is None:
                return {"ok": False, "error": f"secret '{request['label']}' not found"}
            if entry.password:
                return {"ok": True, "text": entry.password}
            try:
                data = entry.attachments[0].data
                return {"ok": True, "text": data.decode("utf-8")}
            except Exception:
                return {"ok": False, "error": "entry is not available as text"}
        if command == "add":
            label = request["label"]
            if self._find_entry(label) is not None:
                return {"ok": False, "error": f"secret '{label}' already exists"}
            data = base64.b64decode(request["data_b64"])
            password = str(request.get("password", ""))
            entry = self.state.kp.add_entry(self.state.kp.root_group, title=label, username="", password=password)
            binary_id = self.state.kp.add_binary(data)
            entry.add_attachment(binary_id, "data")
            self.state.kp.save()
            self.state.kp.reload()
            return {"ok": True}
        if command == "delete":
            label = request["label"]
            entry = self._find_entry(label)
            if entry is None:
                return {"ok": False, "error": f"secret '{label}' not found"}
            self.state.kp.delete_entry(entry)
            self.state.kp.save()
            self.state.kp.reload()
            return {"ok": True}
        if command == "ssh_pack":
            name = request["name"]
            if self._find_ssh_entry(name) is not None:
                return {"ok": False, "error": f"ssh key '{name}' already exists"}
            group = self._find_group(SSH_GROUP_NAME, create=True)
            assert group is not None
            entry = self.state.kp.add_entry(group, title=name, username="", password="")
            private_name = str(request["private_name"])
            private_data = base64.b64decode(request["private_data_b64"])
            private_bin = self.state.kp.add_binary(private_data)
            entry.add_attachment(private_bin, private_name)
            public_name = request.get("public_name")
            public_data_b64 = request.get("public_data_b64")
            if public_name and public_data_b64:
                public_bin = self.state.kp.add_binary(base64.b64decode(public_data_b64))
                entry.add_attachment(public_bin, str(public_name))
            entry.notes = self._encode_ssh_meta(
                {
                    "private_name": private_name,
                    "public_name": public_name,
                }
            )
            self.state.kp.save()
            self.state.kp.reload()
            return {"ok": True}
        if command == "ssh_get":
            name = request["name"]
            entry = self._find_ssh_entry(name)
            if entry is None:
                return {"ok": False, "error": f"ssh key '{name}' not found"}
            meta = self._decode_ssh_meta(entry)
            private_name = meta.get("private_name")
            if not private_name:
                return {"ok": False, "error": "ssh key entry is missing private key metadata"}
            private_attachment = self._attachment_by_name(entry, private_name)
            if private_attachment is None:
                return {"ok": False, "error": f"ssh key entry is missing attachment '{private_name}'"}
            response = {
                "ok": True,
                "private_name": private_name,
                "private_data_b64": base64.b64encode(private_attachment.data).decode("ascii"),
            }
            public_name = meta.get("public_name")
            if public_name:
                public_attachment = self._attachment_by_name(entry, public_name)
                if public_attachment is not None:
                    response["public_name"] = public_name
                    response["public_data_b64"] = base64.b64encode(public_attachment.data).decode("ascii")
            return response
        return {"ok": False, "error": f"unknown command: {command}"}


def _watchdog(server: KexUnixServer, socket_path: str) -> None:
    while True:
        time.sleep(1.0)
        if time.time() - server.state.last_access > server.state.timeout:
            server.shutdown()
            break
    try:
        os.unlink(socket_path)
    except FileNotFoundError:
        pass


def run_server(config: Config, password: str) -> None:
    ensure_private_dir(config.socket_dir)
    socket_path = config.socket_path
    try:
        os.unlink(socket_path)
    except FileNotFoundError:
        pass

    kp = PyKeePass(config.database, password=password)
    state = SessionState(kp=kp, last_access=time.time(), timeout=config.session_timeout)
    server = KexUnixServer(socket_path, state)
    os.chmod(socket_path, 0o600)

    def _cleanup(*_args):
        try:
            server.shutdown()
        finally:
            try:
                os.unlink(socket_path)
            except FileNotFoundError:
                pass

    signal.signal(signal.SIGTERM, _cleanup)
    signal.signal(signal.SIGINT, _cleanup)

    threading.Thread(target=_watchdog, args=(server, socket_path), daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        try:
            os.unlink(socket_path)
        except FileNotFoundError:
            pass
