---
name: secretspec
description: Use SecretSpec to declare secrets in secretspec.toml, integrate a SecretSpec SDK, migrate from dotenv, diagnose provider selection or missing secrets, and run existing commands with scoped access.
license: Apache-2.0
---

# SecretSpec

Commit the names and requirements in `secretspec.toml`. Keep values in the
provider and resolve them where the application needs them. Never ask for
values in chat, paste them into commands, or include them in logs or commits.

For authorized access, state why the task needs the secrets in the SDK or
with `--reason`. Keep that explanation free of sensitive data. It appears
in the [audit log](https://secretspec.dev/concepts/audit/index.md).
If access fails because a reason is missing, supply one for that operation.
Keep `require_reason` intact. Its default is `"agents"`.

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

Secrets are required by default. Keep ordinary settings like `DEBUG` in
application configuration. Reserve `default` for public values. Profiles
normally inherit from `default`, so declare only the differences between
environments. Use a scope (0.17+) for each consumer's subset.

For a new manifest based on an existing dotenv file, use
`secretspec init --from dotenv://.env` without displaying the file. Review
the names against application code to identify optional and environment-specific
requirements. The dotenv provider can keep reading the file during migration.
Once the user requests a copy and the destination is clear, run
`secretspec import --reason "Migrate orders development secrets" dotenv://.env`.
Keep the source file out of Git and leave it in place.

## Integrate an application

When you control the code, prefer a [SecretSpec SDK](https://secretspec.dev/sdk/overview/index.md).
Pass each resolved value directly to the client that needs it. Copying secrets
into the process environment can expose them to child processes and diagnostics.

For example, the [Node.js SDK](https://secretspec.dev/sdk/nodejs/index.md) can
supply just the database URL to the test suite's existing `connect` function.

```js
const { SecretSpec } = require("secretspec");

const resolved = SecretSpec.builder()
  .withScope("tests")
  .withReason("Connect the orders integration tests to PostgreSQL")
  .load();

const db = connect(resolved.secrets.DATABASE_URL.get());
```

If the client takes a file path, declare `as_path = true`. Keep the result
alive while the client needs the file, then use the SDK's cleanup method.

## Check resolution and run existing programs

Use `check --explain` or `check --json` to query providers without printing
values, prompting for missing secrets, or generating them. If a trusted
program already reads environment variables, `run` can launch it unchanged.
These examples use the same profile and scope for both commands.

```sh
secretspec check --profile default --scope tests --explain --reason "Check orders test prerequisites"
secretspec run --profile default --scope tests --reason "Run orders integration tests" -- npm test
```

- A missing required secret causes a nonzero exit. Report the key name.
  If a provider fails, diagnose its setup before treating a key as missing.
- For manual provisioning, verify the destination first. The user can run
  `secretspec set DATABASE_URL --profile default` in their own terminal.
  Setting an existing key replaces its value.
- Review `generate` and `prompt` before launching a program. Resolution can
  persist new values.
- In 0.22+, `run` masks exact secret values in child stdout and stderr.
  Transformed values and file writes can still leak. Avoid `get`, `export`,
  and environment dumps for diagnostics.
- To review recent access for this project, use
  `secretspec audit --project orders -n 10`. Check the actor, reason, and
  outcome without copying the entire log.

See the [CLI reference](https://secretspec.dev/reference/cli/index.md),
[manifest reference](https://secretspec.dev/reference/configuration/index.md),
and [provider guide](https://secretspec.dev/concepts/providers/index.md)
for command options, inheritance, and backend setup.
