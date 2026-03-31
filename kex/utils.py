from __future__ import annotations

import getpass
import os
import shlex
import subprocess
import sys
from pathlib import Path


def die(message: str, exit_code: int = 1) -> None:
    print(f"kex: {message}", file=sys.stderr)
    raise SystemExit(exit_code)


def ensure_private_dir(path: str) -> None:
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)


def _prompt_password_tty(prompt: str, details: str | None = None) -> str:
    full_prompt = prompt if not details else f"{prompt} {details}"
    try:
        with open("/dev/tty", "r+", encoding="utf-8", buffering=1) as tty:
            return getpass.getpass(full_prompt, stream=tty)
    except Exception:
        return getpass.getpass(full_prompt)


def _apple_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _prompt_password_osascript(details: str) -> str:
    body = _apple_escape(details)
    script = f'''
set dialogText to text returned of (display dialog "{body}" default answer "" with hidden answer buttons {{"Cancel", "OK"}} default button "OK" with title "kex unlock")
return dialogText
'''
    proc = subprocess.run(
        ["osascript", "-e", script],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        if "User canceled" in stderr or "-128" in stderr:
            raise KeyboardInterrupt
        raise RuntimeError(stderr or f"osascript failed with status {proc.returncode}")
    return proc.stdout.rstrip("\n")


def prompt_password(
    prompt: str = "KeePass master password:",
    prompt_mode: str = "auto",
    details: str | None = None,
) -> str:
    env_pw = os.environ.get("KEX_PASSWORD")
    if env_pw is not None:
        return env_pw
    env_pw_file = os.environ.get("KEX_PASSWORD_FILE")
    if env_pw_file:
        return Path(env_pw_file).read_text(encoding="utf-8").rstrip("\n")

    mode = prompt_mode.lower().strip()
    if mode not in {"auto", "gui", "tty"}:
        raise ValueError(f"invalid prompt_mode: {prompt_mode}")
    use_gui = mode == "gui" or (mode == "auto" and sys.platform == "darwin")
    if use_gui:
        try:
            return _prompt_password_osascript(details or prompt)
        except KeyboardInterrupt:
            die("prompt cancelled")
        except Exception:
            if mode == "gui":
                raise
    return _prompt_password_tty(f"{prompt} ", details=details)


def run_editor(initial_path: str) -> int:
    editor_cmd = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi"
    if os.path.basename(editor_cmd) == editor_cmd and " " not in editor_cmd:
        return subprocess.run([editor_cmd, initial_path], check=False).returncode
    return subprocess.run(f"{editor_cmd} {shlex.quote(initial_path)}", shell=True, check=False).returncode
