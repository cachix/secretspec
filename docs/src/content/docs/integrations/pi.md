---
title: Pi coding agent
description: Let Pi retrieve model provider API keys from SecretSpec using a command in auth.json
---

Pi can [load an API key from a command](https://pi.dev/docs/latest/providers#load-an-api-key-from-a-command).
Store the command in `auth.json` and let `secretspec get` retrieve the key
when Pi first needs it.

:::note[Native credential storage]
Pi still manages OAuth credentials from `/login`.
[Pi issue #13016](https://github.com/earendil-works/pi/issues/13016)
proposes native SecretSpec storage for API keys and OAuth credentials.
:::

## Store the API key

This example uses Anthropic and the [system keyring](/providers/keyring/).
Create `~/.pi/agent/secretspec.toml` in your [Pi agent directory](https://pi.dev/docs/latest/configuration#agent-directory).
If you use a custom agent directory, adjust the paths throughout.

```toml
[project]
name = "pi"
revision = "1.0"

[profiles.default]
ANTHROPIC_API_KEY = { description = "Anthropic API key for Pi" }
```

Enter the key at the hidden prompt. Check that SecretSpec can retrieve it
without printing the value.

```bash
secretspec --file ~/.pi/agent/secretspec.toml set ANTHROPIC_API_KEY --provider keyring --profile default
secretspec --file ~/.pi/agent/secretspec.toml check --provider keyring --profile default --no-prompt
```

## Configure Pi

Add the `anthropic` entry to `~/.pi/agent/auth.json`. Preserve entries for
other providers. If you already use Anthropic OAuth, replacing its entry
switches Pi to API key billing for that provider.

```json
{
  "anthropic": {
    "type": "api_key",
    "key": "!secretspec --file \"$HOME/.pi/agent/secretspec.toml\" --reason 'Pi model authentication' get ANTHROPIC_API_KEY --provider keyring --profile default"
  }
}
```

The leading `!` tells Pi to run the command in a shell. The explicit manifest
path keeps Pi from picking up a project's `secretspec.toml` when you change
directories. Keep `auth.json` private because other entries may contain tokens.

Check that Pi can resolve the credential, then start a session.

```bash
pi auth check --provider anthropic
pi --provider anthropic
```

For another model provider, change the provider ID in Pi and the secret name
throughout the example. For instance, use `openai` and `OPENAI_API_KEY` for
OpenAI. To change where SecretSpec stores the key, replace `keyring` with
your [SecretSpec provider](/concepts/providers/) in every command.

## Rotate or remove the key

Pi caches the command result for the life of the process. After replacing the
key with `secretspec set`, restart Pi. Restart it after fixing a failed lookup
too.

Use `/logout` in Pi to remove the provider entry from `auth.json`. To delete
the key from SecretSpec as well, run the following command. Revoke it with
Anthropic if it should no longer work.

```bash
secretspec --file ~/.pi/agent/secretspec.toml delete ANTHROPIC_API_KEY --provider keyring --profile default
```
