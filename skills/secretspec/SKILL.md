---
name: secretspec
description: Use SecretSpec to declare application secrets in secretspec.toml, migrate from dotenv, diagnose missing secrets and provider selection, or run a command with the project's secrets.
license: Apache-2.0
---

# SecretSpec

Keep secret **names and requirements** in the project and **values** in the
provider. Never ask for values in chat, paste them into commands, or include
them in logs, examples, or commits.

## Find the active configuration

- Check `secretspec --version`. The [documentation index](https://secretspec.dev/llms.txt)
  tracks `main` and can describe features newer than the installed CLI.
- Locate `secretspec.toml` in the working directory or a parent. Account for
  `--file`, `SECRETSPEC_FILE`, and inherited declarations via `extends`.
  Preserve the project name because providers can use it to address secrets.
- On 0.22+, start troubleshooting with `secretspec config show`. It shows
  which manifest, profile, scope, and provider apply and why, without
  fetching secrets.
- Check each secret's `providers` and `ref`. Project aliases in `[providers]`
  take precedence over user aliases. Reads try providers in order.
  Writes target the first provider. An explicit `--provider` or
  `SECRETSPEC_PROVIDER` replaces the whole chain for every secret.

## Declare or migrate secrets

Edit an existing manifest in place. For a new project, start with the names
the application reads and give each a useful description. This example lets
the orders service run tests with only its database connection.

```toml
[project]
name = "orders"
revision = "1.0"

[profiles.default]
DATABASE_URL = { description = "PostgreSQL connection for orders" }
SENTRY_DSN = { description = "Error reporting endpoint", required = false }

[scopes.tests]
secrets = ["DATABASE_URL"]
```

Secrets are required by default. Reserve `default` for public values. Profiles
normally inherit from `default`. Use a profile for environment differences and
a scope (0.17+) to limit which declared secrets a command receives.

For a new manifest based on an existing dotenv file, use
`secretspec init --from dotenv://.env` without displaying the file. Review
the declarations. Copying values is a separate write. Only when the user
requests it and the destination is clear, run
`secretspec import --reason "Migrate orders development secrets" dotenv://.env`.
Keep the source file out of Git and leave it in place.

## Check resolution and run commands

For authorized secret access, supply a short task-specific `--reason` for the
audit log. SecretSpec requires one for detected agents by default. Keep the
reason free of sensitive data.

These commands check and run the orders tests. Adapt the profile, scope, and
test command to the project. Omit `--scope` if no scope applies.

```sh
secretspec check --profile default --scope tests --explain --reason "Check orders test prerequisites"
secretspec run --profile default --scope tests --reason "Run orders integration tests" -- npm test
```

- `check --explain` and `check --json` query providers without printing values,
  prompting for missing secrets, or generating them. A missing required secret
  causes a nonzero exit. Report the key name and relevant configuration.
  If a provider fails, diagnose its setup before treating a key as missing.
- If a value needs provisioning, have the user enter it in their own terminal
  with `secretspec set DATABASE_URL --profile default` for this example.
  Verify the destination first. Setting an existing key replaces its value.
- Use `run --` only with a trusted command that needs the secrets. Review
  `generate` and `prompt` first because `run` can persist new values.
  Avoid `get`, `export`, and environment dumps for diagnostics. They can
  expose plaintext.

See the [CLI reference](https://secretspec.dev/reference/cli/index.md),
[manifest reference](https://secretspec.dev/reference/configuration/index.md),
and [provider guide](https://secretspec.dev/concepts/providers/index.md)
for command options, inheritance, and backend setup.
