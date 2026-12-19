---
title: "SecretSpec 0.22: Automatic secret redaction"
description: SecretSpec 0.22 redacts secrets in command output, improves cleanup for secret files, and fixes provider security issues.
date: 2026-12-09
authors:
  - domen
draft: false
---

A debug print can put an API token in a CI log or a coding agent’s transcript.
In SecretSpec 0.22, `secretspec run` automatically replaces exact secret
values with `[REDACTED]` in the command’s stdout and stderr. With `API_TOKEN`
declared in your manifest, you can try it with a dummy value.

```console
$ API_TOKEN=example-token secretspec run --provider env -- \
    sh -c 'printf "API_TOKEN=%s\n" "$API_TOKEN"'
API_TOKEN=[REDACTED]
```

The command receives the original value. The filter also masks the contents
of secret files and the values used to compose or derive a secret, while
preserving terminal color codes. Rust applications can use the same redactor
on their own output, and `Debug` output for resolved secrets now hides their
values. [Output redaction reference](/reference/configuration/#output-redaction)

:::caution[Prefer SDK integration for secrets]
Avoid passing secret values through environment variables when you control
the application code. Child processes can inherit those values, and
diagnostics can expose them. Resolve secrets directly through a
[SecretSpec SDK](/sdk/overview/).

Read more in [Where .env Went Wrong](/blog/where-env-went-wrong/) and
[Secrets Don’t Belong in Config](/blog/secrets-dont-belong-in-config/).
:::

## Security fixes

### Secret file cleanup

By default, `as_path = true` gives your app the path to a private temporary
file on Linux, macOS, and Windows. In 0.22, `secretspec check` deletes the
decrypted files it creates on normal exit. `secretspec run` removes its files
when the command finishes normally. If you get a path from `secretspec get`
or `secretspec export`, your script is responsible for removing the file.
On Windows, SecretSpec now creates its secret-file directory with private
permissions even under a shared temporary directory.
[File delivery reference](/reference/configuration/#as_path-option)

SDK callers can explicitly release secret files in 0.22. We also published
`file-lease` for Rust applications that opt into memory-backed files. It uses
sealed memory files on Linux and RAM disks on macOS. On both platforms,
the crate cleans up leased files when the process that owns them exits.
On macOS, leases with the same owner can share RAM volumes.
[`file-lease` crate documentation](https://docs.rs/file-lease/0.2.1/file_lease/) ·
[Rust file lifetimes](/sdk/rust/#process-owned-file-lifetimes)

### Provider security

SecretSpec 0.22 removes secret-bearing input from parser warnings and error
messages for dotenv and age-encrypted dotenv files.
[Security advisory GHSA-45r9-46m3-jr93](https://github.com/cachix/secretspec/security/advisories/GHSA-45r9-46m3-jr93)

In 0.22, new Secure Notes created by `secretspec set` or `secretspec import`
hide their value in the 1Password app. Updating an older SecretSpec note
through either command also conceals its value.
[New Secure Notes (#573)](https://github.com/cachix/secretspec/pull/573) ·
[Existing Secure Notes (#577)](https://github.com/cachix/secretspec/pull/577)

SecretSpec 0.22 updates its dependencies to fix security issues in Azure Key
Vault authentication, TLS certificate verification, HTTP/2 response handling,
and URL origin handling. [Security dependency update (#576)](https://github.com/cachix/secretspec/pull/576)

## Credential generation and TLS fixes

SecretSpec 0.21 shipped SSH and OpenPGP key generation. In 0.22, we fixed
support for the other formats described in the 0.21 post, including
passphrases, BIP-39 mnemonics, WireGuard keys, signing JWKs, age identities,
and X.509 identities.
[Key generation in SecretSpec 0.21](/blog/secretspec-0-21-resolver-ipc-external-providers-and-binary-secrets/#key-generation)
· [Credential generation fix (#483)](https://github.com/cachix/secretspec/pull/483)

You can derive a PEM certificate and key or a password-protected PKCS#12
archive from one generated or imported TLS identity. In 0.22, the resolver
stores both protected and unprotected PKCS#12 archives correctly, and exports
preserve Unicode in certificate subjects. SecretSpec now generates and
converts X.509 identities without an OpenSSL dependency.
[Derived secrets reference](/reference/configuration/#derived-typed-secrets-022)

## Elixir SDK

The Elixir SDK (0.22+) lets you read a named secret from your existing
`secretspec.toml`. It requires Elixir 1.19 or later and uses the SecretSpec
executable (0.21 or later) on `PATH`.
[Elixir SDK setup](/sdk/elixir/#install) ·
[Elixir package on Hex](https://hex.pm/packages/secretspec/0.22.0)

```elixir
{:ok, %SecretSpec.Secret{value: database_url}} =
  SecretSpec.with_session(
    [manifest: "secretspec.toml", profile: "production"],
    fn session ->
      SecretSpec.Session.get(session, "DATABASE_URL",
        representation: :value,
        purpose: %{consumer: "my_app", operation: "connect"}
      )
    end
  )
```

## Container images

Starting with 0.22.0, copy the static SecretSpec binary from a versioned image
on GitHub Container Registry. The image supports Linux on amd64 and arm64.

```dockerfile
FROM ghcr.io/cachix/secretspec:0.22.0 AS secretspec-bin
FROM alpine:3.23
RUN apk add --no-cache ca-certificates
COPY --from=secretspec-bin /secretspec /usr/local/bin/secretspec
```

Keep CA certificates in your application image for HTTPS providers and install
any external tools your provider calls. [Installation quick start](/quick-start/#installation)

## Other changes in 0.22

### CLI and manifests

- `secretspec config show` displays the effective settings and where each came
  from. Add `--json` for scripts, or use `config global show` for the saved
  user configuration. [CLI reference](/reference/cli/#config-show)
- Select the profile for a migration with `secretspec import --profile`.
  Use `secretspec add --optional` or `--required` to override a profile's
  default for a new declaration. [Import](/reference/cli/#import) ·
  [Add](/reference/cli/#add-018)
- `secretspec init` adds the schema directive for editor autocomplete, and
  SecretSpec warns when it encounters an unknown field in a secret
  declaration. [Init](/reference/cli/#init)
- Run an editor or shell with `secretspec run --config-env=clear` so programs
  it starts can discover their own SecretSpec settings. [Child configuration environment](/reference/cli/#child-configuration-environment)

### Provider updates

- Delete individual SOPS values with `secretspec delete` or remove them from
  the source after a verified move with `secretspec import --delete-source`.
  [SOPS provider](/providers/sops/)
- Use `extract` to select nested JSON fields in Vault or OpenBao. You can also
  combine `extract` with `from` to select a JSON or INI field from another
  declared secret. [Extraction reference](/reference/configuration/#structured-extraction-019)
- Load a Bitwarden Password Manager session from another provider, or read a
  named field from an existing Proton Pass item. [Bitwarden](/providers/bw/#provider-credentials) ·
  [Proton Pass](/providers/protonpass/#use-existing-secrets)
- Provider reads retry recognized temporary failures.
  [Provider retries](/concepts/providers/#transient-failures)
- 1Password can read fields in vaults named with `:` or items named with
  `/`. Scaleway updates create a new version of an existing secret, and
  KeePass saves use the deletion metadata format expected by stricter
  KeePass clients.

### SDK updates

- Rust adds async providers and a read-only API for resolving bytes without
  generating secrets, creating files, or updating caches. Synchronous calls
  to remote providers also work inside single-threaded Tokio runtimes.
  [Async backends](/development/adding-providers/#async-backends) ·
  [Read-only resolution (#570)](https://github.com/cachix/secretspec/pull/570)
- PHP can open file secrets as memory-only streams. If the Node.js SDK
  cannot load its native addon, it reports errors for both the local build
  and the platform package.
  [PHP SDK](/sdk/php/#files-as_path) ·
  [Node.js loader fix (#582)](https://github.com/cachix/secretspec/pull/582)
- Python builds include wheels for free-threaded CPython 3.14 and a source
  distribution. [Python packaging update (#501)](https://github.com/cachix/secretspec/pull/501)
- IPC keeps integers within JavaScript's exact range. Rust and C clients
  accept additional response fields from newer compatible peers.
  [IPC reference](/reference/ipc-wire/#forward-compatibility)

## Upgrading

Use your usual installation method or run
`cargo install --locked secretspec --version 0.22.0`.
[Version 0.22.0 shell installer](https://install.secretspec.dev/v0.22.0) ·
[Installation quick start](/quick-start/#installation)

If a script parses output from `secretspec run`, check how it handles
`[REDACTED]` markers. Redaction uses pipes, which can affect terminal
detection and buffering in interactive programs.
[Output redaction reference](/reference/configuration/#output-redaction)

Interactive prompts now return an error when standard error is redirected.

Rust integrations that construct a `ResolveResponse` directly now need to set
`file_lease_id`. Call `close()` to explicitly release its files.
[Rust file lifetimes](/sdk/rust/#process-owned-file-lifetimes)

[Full changelog](https://github.com/cachix/secretspec/blob/main/CHANGELOG.md)

## What’s next

- [NixOS integration](https://github.com/cachix/secretspec/pull/569) would
  resolve secrets on the host and deliver them to services at runtime,
  keeping secret values out of the Nix store.
- [Dynamic secrets RFC](https://github.com/cachix/secretspec/issues/11#issuecomment-7483448531)
  proposes support for short-lived credentials issued on demand, with
  renewal, rotation, and expiry.
