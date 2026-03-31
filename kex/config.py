from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore


DEFAULT_TIMEOUT = 900.0
DEFAULT_PROMPT_MODE = "auto"
DEFAULT_STATE_SUBDIR = "Library/Application Support/kex"
PROJECT_CONFIG_NAMES = (".kex.toml",)
PROJECT_DB_NAMES = ("secrets.kdbx", "kex.kdbx")


@dataclass(slots=True)
class Config:
    database: str
    session_timeout: float = DEFAULT_TIMEOUT
    prompt_mode: str = DEFAULT_PROMPT_MODE
    state_dir: str = ""

    @classmethod
    def load(cls, config_path: str | None = None, *, allow_missing_database: bool = False) -> "Config":
        raw: dict = {}
        if config_path is None:
            config_path = os.environ.get("KEX_CONFIG_PATH") or os.environ.get("KEX_CONFIG")
        if config_path is None:
            candidate = Path.home() / ".config" / "kex" / "config.toml"
            if candidate.exists():
                config_path = str(candidate)
        if config_path is not None:
            with open(config_path, "rb") as f:
                raw = tomllib.load(f)

        if allow_missing_database:
            try:
                database = resolve_database(raw)
            except FileNotFoundError:
                database = str((Path.cwd() / "secrets.kdbx").resolve())
        else:
            database = resolve_database(raw)
        session_timeout = float(raw.get("session_timeout", DEFAULT_TIMEOUT))
        prompt_mode = str(raw.get("prompt_mode", DEFAULT_PROMPT_MODE))
        state_dir = raw.get("state_dir")
        if state_dir is None:
            state_dir = str(Path.home() / DEFAULT_STATE_SUBDIR)
        else:
            state_dir = os.path.expandvars(os.path.expanduser(str(state_dir)))

        return cls(
            database=database,
            session_timeout=session_timeout,
            prompt_mode=prompt_mode,
            state_dir=state_dir,
        )

    @property
    def database_path(self) -> Path:
        return Path(self.database)

    @property
    def database_name(self) -> str:
        return self.database_path.name

    @property
    def database_id(self) -> str:
        canonical = os.path.realpath(os.path.expanduser(self.database)).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()[:16]

    @property
    def socket_path(self) -> str:
        return str(Path(self.state_dir) / "sessions" / f"{self.database_id}.sock")

    @property
    def log_path(self) -> str:
        return str(Path(self.state_dir) / "sessions" / f"{self.database_id}.log")

    @property
    def socket_dir(self) -> str:
        return str(Path(self.socket_path).parent)


def _find_repo_root(start: Path) -> Path | None:
    current = start.resolve()
    if current.is_file():
        current = current.parent
    for path in (current, *current.parents):
        for name in PROJECT_CONFIG_NAMES + PROJECT_DB_NAMES:
            if (path / name).exists():
                return path
    return None


def _load_project_config(repo_root: Path) -> dict:
    project_config = repo_root / ".kex.toml"
    if not project_config.exists():
        return {}
    with open(project_config, "rb") as f:
        raw = tomllib.load(f)
    return dict(raw)


def resolve_database(global_raw: dict | None = None) -> str:
    global_raw = global_raw or {}

    env_db = os.environ.get("KEX_DATABASE")
    if env_db:
        return _normalize_path(env_db, base=Path.cwd())

    repo_root = _find_repo_root(Path.cwd())
    if repo_root is not None:
        project_raw = _load_project_config(repo_root)
        project_db = project_raw.get("database")
        if project_db:
            return _normalize_path(str(project_db), base=repo_root)
        for name in PROJECT_DB_NAMES:
            candidate = repo_root / name
            if candidate.exists():
                return str(candidate.resolve())

    config_db = global_raw.get("database")
    if config_db:
        return _normalize_path(str(config_db), base=Path.home())

    raise FileNotFoundError(
        "could not resolve KeePass database; set KEX_DATABASE, add .kex.toml, or place secrets.kdbx in the repo"
    )


def _normalize_path(value: str, base: Path) -> str:
    expanded = os.path.expandvars(os.path.expanduser(value))
    path = Path(expanded)
    if not path.is_absolute():
        path = base / path
    return str(path.resolve())
