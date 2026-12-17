---
title: Cloudflare Wrangler
description: Authenticate Wrangler with a Cloudflare API token from SecretSpec and deploy a Worker.
---

Wrangler reads [`CLOUDFLARE_API_TOKEN`](https://developers.cloudflare.com/workers/wrangler/system-environment-variables/)
from its environment. Use `secretspec run` to supply the token when you deploy
a Worker without saving it in a project `.env` file or your shell profile.

To publish secrets for a Worker to use at runtime, see the
[Cloudflare Secrets Store provider](/providers/cloudflare/).

## Store the API token

[Create a Cloudflare API token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/)
with the permissions and account access your deployment needs. Choose a
secure, writable [provider](/concepts/providers/) with `secretspec config init`
if you haven't configured one yet.

In your Worker project, create `secretspec.toml`. If you already have one,
keep its project name and add the token and scope to the existing manifest.
The `wrangler` [scope](/concepts/scopes/) (SecretSpec 0.17+) limits Wrangler
to just the API token from this manifest.

```toml
[project]
name = "my-worker"
revision = "1.0"

[profiles.default]
CLOUDFLARE_API_TOKEN = { description = "Deploy my-worker with Wrangler" }

[scopes.wrangler]
secrets = ["CLOUDFLARE_API_TOKEN"]
```

Enter the token at the hidden prompt. Commit only the declaration.

```bash
secretspec set CLOUDFLARE_API_TOKEN
```

## Deploy a Worker

Run `whoami` to check which Cloudflare account the token can access before
deploying.

```bash
secretspec run --scope wrangler -- wrangler whoami
secretspec run --scope wrangler -- wrangler deploy
```

If Wrangler is installed locally in your project, replace `wrangler` after
`--` with `npx wrangler`.

## What about `wrangler login`?

The API token takes precedence over [Wrangler authentication profiles](https://developers.cloudflare.com/workers/wrangler/profiles/)
for these commands. Existing OAuth credentials stay where Wrangler stored them.

When Wrangler refreshes an OAuth session, it needs to save the replacement
tokens. Environment injection alone can't write them back to SecretSpec.
[Cloudflare discussion #17671](https://github.com/cloudflare/workers-sdk/discussions/17671)
proposes letting Wrangler read, replace and delete OAuth credentials through
an external helper. If you'd use this with SecretSpec, upvote the proposal
or share your use case there.
