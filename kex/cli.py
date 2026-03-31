from __future__ import annotations

import argparse
import sys

from .client import Client
from .config import Config
from .daemon import run_server
from .utils import die


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="kex - KeePass secrets with macOS session daemon")
    parser.add_argument("--config", "-c", help="Path to config.toml")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("unlock", help="Prompt for the KeePass master password and start the session daemon")
    sub.add_parser("lock", help="Stop the session daemon")
    sub.add_parser("status", help="Show whether the daemon is running")
    sub.add_parser("list", help="List secret labels")
    sub.add_parser("init", help="Create a new KeePass database")
    sub.add_parser("resolve", help="Print the resolved KeePass database path")

    p_get = sub.add_parser("get", help="Write a binary secret to stdout")
    p_get.add_argument("label")

    p_get_text = sub.add_parser("get-text", help="Write a text secret to stdout")
    p_get_text.add_argument("label")

    p_add = sub.add_parser("add", help="Add a secret from a file or editor")
    p_add.add_argument("label")
    p_add.add_argument("file", nargs="?", default=None)

    p_del = sub.add_parser("delete", help="Delete a secret")
    p_del.add_argument("label")

    p_ssh_pack = sub.add_parser("ssh-pack", help="Store an SSH keypair in the special ssh group")
    p_ssh_pack.add_argument("private_key", help="Path to the private SSH key file")
    p_ssh_pack.add_argument("--public-key", help="Path to the public SSH key file; defaults to <private>.pub when present")
    p_ssh_pack.add_argument("--name", help="Entry name inside the ssh group; defaults to the private key filename")

    p_ssh_unpack = sub.add_parser("ssh-unpack", help="Install an SSH keypair from the ssh group into ~/.ssh or another directory")
    p_ssh_unpack.add_argument("name", help="Entry name inside the ssh group")
    p_ssh_unpack.add_argument("--dest-dir", help="Destination directory; defaults to ~/.ssh")
    p_ssh_unpack.add_argument("--force", action="store_true", help="Overwrite existing files if present")

    p_ssh_remove = sub.add_parser("ssh-remove", help="Remove an unpacked SSH keypair from ~/.ssh or another directory")
    p_ssh_remove.add_argument("name", help="Entry name inside the ssh group")
    p_ssh_remove.add_argument("--dest-dir", help="Destination directory; defaults to ~/.ssh")
    p_ssh_remove.add_argument("--missing-ok", action="store_true", help="Do not fail if files are already absent")

    sub.add_parser("daemon", help=argparse.SUPPRESS)
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    try:
        cfg = Config.load(args.config, allow_missing_database=(args.command == "init"))
    except FileNotFoundError as exc:
        die(str(exc))
    client = Client(cfg)

    if args.command == "unlock":
        client.unlock()
        return
    if args.command == "lock":
        client.lock()
        return
    if args.command == "status":
        print("ready" if client.status() else "locked")
        return
    if args.command == "resolve":
        print(cfg.database)
        return
    if args.command == "list":
        for name in client.list():
            print(name)
        return
    if args.command == "get":
        try:
            sys.stdout.buffer.write(client.get(args.label))
            sys.stdout.buffer.flush()
        except BrokenPipeError:
            try:
                sys.stdout.close()
            except Exception:
                pass
            raise SystemExit(0)
        return
    if args.command == "get-text":
        try:
            print(client.get_text(args.label), end="")
        except BrokenPipeError:
            try:
                sys.stdout.close()
            except Exception:
                pass
            raise SystemExit(0)
        return
    if args.command == "init":
        client.init_db()
        return
    if args.command == "add":
        client.add(args.label, args.file)
        return
    if args.command == "delete":
        client.delete(args.label)
        return
    if args.command == "ssh-pack":
        client.ssh_pack(args.private_key, public_key=args.public_key, name=args.name)
        return
    if args.command == "ssh-unpack":
        paths = client.ssh_unpack(args.name, dest_dir=args.dest_dir, force=args.force)
        for path in paths:
            print(path)
        return
    if args.command == "ssh-remove":
        client.ssh_remove(args.name, dest_dir=args.dest_dir, missing_ok=args.missing_ok)
        return
    if args.command == "daemon":
        password = sys.stdin.read()
        if not password:
            die("missing daemon password on stdin")
        run_server(cfg, password)
        return

    parser.error(f"unknown command: {args.command}")
