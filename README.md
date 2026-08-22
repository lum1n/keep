# keep

Keep secrets away from your coding agents.

A project may contain references such as:

```
STRIPE_SECRET_KEY=keep://stripe.secret_key
OPENAI_API_KEY=keep://openai.api_key
```

The values live outside the project, in a globally stored [age](https://age-encryption.org/)-encrypted vault. An agent that can read `.env` and the rest of the project only sees the `keep://...` references.

`keep get` is for the human. Coding agents must not be able to run it.

## Install

macOS and Linux. Requires Go 1.22 or later to build.

```bash
git clone https://github.com/lum1n/keep.git
cd keep
go build -o keep .
```

Put the binary on your host `PATH`, not inside a sandboxed agent environment.

## Usage

```bash
# store a secret (prompted if stdin is a terminal)
keep set stripe.secret_key
printf '%s' 'sk_live_...' | keep set stripe.secret_key

# print the project-side reference
# keep set writes: keep://stripe.secret_key

# read a secret — human only
keep get stripe.secret_key

# list names (not values)
keep list

# delete a secret
keep remove stripe.secret_key
```

Do not pass secret values as command-line arguments. They would show up in process listings and shell history.

In the project, store only the reference:

```
STRIPE_SECRET_KEY=keep://stripe.secret_key
```

Resolving `keep://...` when launching an application is intentionally not part of this first version.

## Vault layout

Default location: `~/.config/keep/`

Override with `$KEEP_DIR`, or `$XDG_CONFIG_HOME/keep` when `KEEP_DIR` is unset.

| File | Role |
| --- | --- |
| `identity` | age X25519 secret key (the decryption key) |
| `vault.age` | age-encrypted JSON map of named secrets |

Both files are created with mode `0600`. The directory is `0700`.

The identity is generated on the first `keep set`. Encryption uses the official Go age library (`filippo.io/age`). keep does not invent a cipher.

Plaintext secret values are never written to the project.

## Security model

The goal is not to let coding agents use secrets. The goal is to ensure they cannot read them at all.

### Boundary

```
Host
  ~/.config/keep/
      identity          ← decryption key
      vault.age         ← ciphertext only
  keep CLI              ← host binary
       │
       │ not exposed to the sandbox
       ▼
botsen / Bubblewrap
  project/
    .env
      STRIPE_SECRET_KEY=keep://stripe.secret_key
  coding agent
```

The agent may freely read project files. Those files must contain `keep://<name>` references, not values.

The agent must not have access to:

* the vault directory (`~/.config/keep/`, or `$KEEP_DIR` / `$XDG_CONFIG_HOME/keep`)
* the age identity (the decryption key)
* the `keep` binary
* host credential stores (for example `~/.gnupg`, macOS Keychain, libsecret)
* host secret-related Unix sockets (ssh-agent, gpg-agent, gnome-keyring, and similar)

Hiding `keep` from `$PATH` is not enough. The sandbox must provide filesystem and process isolation.

### What keep protects

* Secret values are not stored in the project, so a project-scoped agent does not see them in `.env` or source.
* `vault.age` is age ciphertext. Tests assert that stored values do not appear as plaintext in the vault directory.
* Encryption is defense in depth for the vault blob (a copied `vault.age` without `identity` is not readable).

### What keep does not protect

* A process that can read both `identity` and `vault.age` can decrypt every secret.
* `keep get` prints plaintext to stdout. Anyone who can run `keep` can read secrets.
* Secrets exist in process memory while keep is running.
* If you run a coding agent on the host without a sandbox, it can read the vault the same way you can.

Isolation is the security boundary. Encryption is not a substitute for it.

### botsen / Bubblewrap

keep does not implement the sandbox. botsen should, using Bubblewrap.

This repository does not contain botsen and does not change it. When the two are integrated, botsen should construct the sandbox so the agent cannot reach keep or the vault. In particular it should:

* not bind-mount `~/.config/keep`, `$XDG_CONFIG_HOME/keep`, or `$KEEP_DIR`
* not bind-mount the `keep` binary (including `~/.local/bin/keep` and similar host install paths)
* not pass `KEEP_DIR` into the sandbox
* not bind-mount host credential stores
* not bind-mount secret-related sockets under `/run/user` or `$XDG_RUNTIME_DIR`
* not put the real host `$HOME` in front of the agent unless those paths are excluded

A typical Bubblewrap shape for this is: unshare namespaces, give the agent the project directory, and only add explicit host binds that the agent needs. keep paths are not among those binds.

Do not solve this by renaming the binary or dropping it from `PATH`. If the filesystem still contains the vault or the identity, the agent can decrypt.

### Threats this first version accepts

* No passphrase wrapping of the identity. Unlocking later for `keep run` / app launch is simpler with a file identity; a passphrase can be added later.
* No file locking. Concurrent `keep set` / `keep remove` can lose an update.
* No application launcher that resolves `keep://...` into a process environment.

## Development

```bash
go test ./...
```

The tests store a distinctive canary value, then fail if that value appears in `vault.age`, `identity`, or any other file in the vault directory.
