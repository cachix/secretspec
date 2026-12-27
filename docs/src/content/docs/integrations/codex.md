---
title: Codex
description: Use an OpenAI API key from SecretSpec in a separate Codex CLI profile
---

Run `codex --profile secretspec` to use an OpenAI API key from SecretSpec.
Running `codex` without the profile keeps your usual sign-in and model provider.
Requests made with the API key are billed to the API account.

:::note[Native credential storage]
Codex still manages credentials from `codex login` and `codex mcp login`.
[OpenAI Codex issue #66996](https://github.com/openai/codex/issues/66996)
proposes native SecretSpec storage for both, including OAuth refresh and logout.
:::

## Store the API key

This example uses the [system keyring](/providers/keyring/) and the default
Codex home, `~/.codex`. If you set `CODEX_HOME`, use that directory throughout.
Create the directory if needed, then save this declaration in
`~/.codex/secretspec.toml`.

```toml
[project]
name = "codex"
revision = "1.0"

[profiles.default]
OPENAI_API_KEY = { description = "OpenAI API key for Codex" }
```

Enter the key at the hidden prompt. Check that SecretSpec can retrieve it
without printing the value.

```bash
secretspec --file ~/.codex/secretspec.toml set OPENAI_API_KEY --provider keyring --profile default
secretspec --file ~/.codex/secretspec.toml check --provider keyring --profile default --no-prompt
```

## Create a Codex profile

Codex CLI 0.134.0 and later load [named profiles](https://developers.openai.com/codex/config-advanced/#profiles)
from separate files. Save the following in `~/.codex/secretspec.config.toml`.
Replace `/home/alex/.codex/secretspec.toml` with the absolute path to your
manifest. Codex passes the arguments directly to `secretspec`, so the shell
won't expand `~` or `$HOME` here.

```toml
model_provider = "secretspec"

[model_providers.secretspec]
name = "OpenAI via SecretSpec"
base_url = "https://api.openai.com/v1"
wire_api = "responses"

[model_providers.secretspec.auth]
command = "secretspec"
args = [
  "--file", "/home/alex/.codex/secretspec.toml",
  "--reason", "Codex model authentication",
  "get", "OPENAI_API_KEY", "--provider", "keyring", "--profile", "default",
]
```

Start Codex with the profile. If your base configuration doesn't select a
model, pass `--model` with a model available to your API account.

```bash
codex --profile secretspec
```

Codex runs the [authentication command](https://developers.openai.com/codex/config-reference/#configtoml)
without interactive input. Make sure `secretspec` is on Codex's `PATH` and
the provider can return the key without prompting. To use another
[SecretSpec provider](/concepts/providers/), replace `keyring` in both the
shell commands and the profile.

## Rotate or remove the key

Run the same `set` command to replace the key. Codex caches the result for
five minutes by default. Restart Codex to pick up a change immediately.

To stop using the profile, remove `secretspec.config.toml`. To delete the
stored key as well, run the following command. Revoke the key with OpenAI
if it should no longer work.

```bash
secretspec --file ~/.codex/secretspec.toml delete OPENAI_API_KEY --provider keyring --profile default
```
