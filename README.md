# kex

`kex` is a small CLI for storing secrets in Git as an encrypted KeePass database (`.kdbx`).

I created this tool for my personal Nix / NixOS workflow, especially for use with [Colmena](https://github.com/zhaofengli/colmena).

Compared to tools like `git-crypt`, `transcrypt`, or `sops`, the main difference is that the encrypted data is just a normal KeePass database. That means you can use **KeePassXC** as a GUI to inspect or edit secrets when needed.

At the moment, the best-supported platform is macOS as the GUI password prompts only work there.

## Typical setup

```text
my-repo/
  .kex.toml
  secrets.kdbx
  flake.nix
  ...
```

Example `.kex.toml`:

```toml
database = "./secrets.kdbx"
```

## Usage

Create a new database:

```bash
kex init
```

List secrets:

```bash
kex list
```

Read a text secret:

```bash
kex get-text my-secret
```

Read a binary secret:

```bash
kex get my-secret > secret.bin
```

Add a secret from your editor:

```bash
kex add my-secret
```

Add a secret from a file:

```bash
kex add my-secret ./secret.txt
```

Delete a secret:

```bash
kex delete my-secret
```

Show which database is in use:

```bash
kex resolve
```

Lock the current session:

```bash
kex lock
```

## Database lookup

`kex` looks for the database in this order:

1. `KEX_DATABASE`
2. nearest `.kex.toml`
3. nearest `secrets.kdbx`
4. nearest `kex.kdbx`

## Nix

```bash
nix develop
nix run . -- list
nix run .#tests
```

## Note

I build `kex v2` with the help of AI tools.

Version `v1` was written entirely by hand. My switch from Linux to macOS made a larger adaptation necessary, and realistically I would not have found the time to do that rework fully by hand.

For me this works quite stable but if you notice bugs or other issues, pull requests are very welcome.