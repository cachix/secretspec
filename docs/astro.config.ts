import { defineConfig } from "astro/config";
import starlight from "@astrojs/starlight";
import starlightLlmActions from "starlight-llm-actions";
import starlightBlog from "starlight-blog";
import { siteKitAstro } from "@cachix/site-kit/astro";
import { siteKitStarlight } from "@cachix/site-kit/starlight";
import { siteBlogOptions } from "@cachix/site-kit/starlight/blog";
import { siteLlmActionsOptions } from "@cachix/site-kit/starlight/llms";
import { preserveHeadingIdPlugin } from "./src/lib/preserve-heading-id.mjs";

export default defineConfig({
  site: "https://secretspec.dev/",
  markdown: {
    remarkPlugins: [preserveHeadingIdPlugin],
  },
  redirects: {
    "/reference/adding-providers": "/development/adding-providers",
    "/ci": "/ci/github-actions",
  },
  integrations: [
    siteKitAstro({ github: { repository: "cachix/secretspec" } }),
    starlight({
      plugins: [
        siteKitStarlight(),
        starlightBlog(siteBlogOptions()),
        starlightLlmActions(siteLlmActionsOptions(`SecretSpec separates secret declarations from storage. Commit \`secretspec.toml\` with the names and requirements your application needs. Keep values in a provider.

## Coding agents

- [Official SecretSpec skill](https://secretspec.dev/skill.md) covers manifests, SDK integration, migration, and troubleshooting.
- Check \`secretspec --version\` against the version notices in these docs. The site tracks the main branch.
- Use \`secretspec config show\` (0.22+) to inspect configuration without fetching secrets.
- Include a task-specific \`--reason\` when accessing secrets. Detected agents need one by default. Keep values out of the reason, commands, and logs.

## Deliver secrets to an application

When you control the code, use a [SecretSpec SDK](https://secretspec.dev/sdk/overview/index.md) to pass each secret directly to its consumer.
For clients that expect files, declare \`as_path = true\` and release the files after use.
Use a scope (0.17+) to limit which declared secrets each consumer receives.

For existing programs that expect environment variables, check resolution without printing values, then launch the trusted program with \`run\`.
In 0.22+, \`run\` masks exact values in child stdout and stderr. Transformed values can still leak.

\`\`\`sh
secretspec check --explain --reason "Check test prerequisites"
secretspec run --reason "Run integration tests" -- npm test
\`\`\`

## Declare secrets

\`\`\`toml
[project]
name = "my-app"
revision = "1.0"

[profiles.default]
DATABASE_URL = { description = "PostgreSQL connection string" }
REDIS_URL = { description = "Redis cache", required = false }
\`\`\`

For a new project, \`secretspec init --from dotenv://.env\` discovers declarations.
[Importing values](https://secretspec.dev/migration/index.md) is a separate write to the destination provider.

## Composed Secrets (0.16+)

\`composed\` derives a read-only value from other declared secrets with strict,
order-independent \`\${UPPERCASE_NAME}\` references. Names must match
\`[A-Z][A-Z0-9_]*\`; it does not perform dotenv, shell, ambient-environment, or
recursive expansion.

## Providers

Values can be resolved from: keyring (default), KeePass KDBX (0.17+), dotenv files, plaintext file directories (0.19+), EJSON files (0.20+, read-only), environment variables, systemd service credentials (0.17+), 1Password, Gopass (0.15+), LastPass, Dashlane (0.18+, read-only), Pass, Proton Pass, Passbolt (0.19+), Keeper Secrets Manager (0.18+), Doppler (0.21+), Google Cloud Secret Manager, AWS Secrets Manager, AWS Systems Manager Parameter Store (0.18+), Scaleway Secret Manager (0.17+), Tailscale Setec (0.21+), HashiCorp Vault, OpenBao (0.17+),Bitwarden Password Manager (0.18+), Bitwarden Secrets Manager, Azure Key Vault, Azure App Configuration (0.20+), Infisical (0.16+), age (0.17+), SOPS (0.17+), BeyondTrust Password Safe (0.20+, read-only), or Kubernetes (0.20+). Fly.io application secrets and Cloudflare Secrets Store entries can be published through the write-only fly and cloudflare providers (0.20+). The null provider (0.19+) uses manifest defaults, ephemeral generation, or ephemeral run prompts without storage.`,
        )),
      ],
      title: "SecretSpec",
      head: [
        {
          tag: "meta",
          attrs: {
            property: "og:image",
            content: "https://secretspec.dev/social-card.png",
          },
        },
        {
          tag: "meta",
          attrs: {
            property: "og:image:alt",
            content: "SecretSpec — A declarative interface for every secret provider.",
          },
        },
        {
          tag: "meta",
          attrs: { property: "og:image:width", content: "1200" },
        },
        {
          tag: "meta",
          attrs: { property: "og:image:height", content: "630" },
        },
        {
          tag: "meta",
          attrs: { property: "og:image:type", content: "image/png" },
        },
        {
          tag: "meta",
          attrs: {
            name: "twitter:image",
            content: "https://secretspec.dev/social-card.png",
          },
        },
        {
          tag: "meta",
          attrs: {
            name: "twitter:image:alt",
            content: "SecretSpec — A declarative interface for every secret provider.",
          },
        },
      ],
      logo: {
        light: "./src/assets/logo.svg",
        dark: "./src/assets/logo-dark.svg",
        replacesTitle: true,
      },
      social: [
        {
          icon: "github",
          label: "GitHub",
          href: "https://github.com/cachix/secretspec",
        },
        {
          icon: "discord",
          label: "Discord",
          href: "https://discord.gg/naMgvexb6q",
        },
      ],
      customCss: ["./src/styles/custom.css", "./src/styles/landing.css"],
      sidebar: [
        {
          label: "Getting Started",
          items: [
            { label: "Quick Start", slug: "quick-start" },
            { label: "Basic Usage", slug: "basic-usage" },
            { label: "Migration", slug: "migration" },
          ],
        },
        {
          label: "Concepts",
          items: [
            { label: "Overview", slug: "concepts/overview" },
            { label: "Comparison", slug: "comparison" },
            {
              label: "secretspec.toml",
              slug: "concepts/declarative",
            },
            {
              label: "secretspec.toml Inheritance",
              slug: "concepts/inheritance",
            },
            { label: "Profiles", slug: "concepts/profiles" },
            {
              label: "Scopes",
              slug: "concepts/scopes",
            },
            {
              label: "Secret Generation",
              slug: "concepts/generation",
            },
            {
              label: "Composed Secrets",
              slug: "concepts/composed-secrets",
            },
            {
              label: "Secret References",
              slug: "concepts/references",
            },
            {
              label: "Audit Logging",
              slug: "concepts/audit",
            },
            {
              label: "Providers",
              items: [
                { label: "Providers", slug: "concepts/providers" },
                {
                  label: "Provider fallback",
                  slug: "concepts/providers/fallback",
                },
                {
                  label: "Provider caching",
                  slug: "concepts/providers/caching",
                },
              ],
            },
          ],
        },
        {
          label: "Providers",
          items: [
            { label: "Keyring", slug: "providers/keyring" },
            {
              label: "KeePass KDBX",
              slug: "providers/kdbx",
            },
            { label: "Dotenv", slug: "providers/dotenv" },
            {
              label: "Files",
              slug: "providers/file",
            },
            { label: "Environment Variables", slug: "providers/env" },
            {
              label: "EJSON",
              slug: "providers/ejson",
            },
            {
              label: "Null",
              slug: "providers/null",
            },
            {
              label: "systemd Credentials",
              slug: "providers/systemd-credential",
            },
            {
              label: "Fly.io Secrets",
              slug: "providers/fly",
            },
            {
              label: "Cloudflare Secrets Store",
              slug: "providers/cloudflare",
            },
            { label: "Pass", slug: "providers/pass" },
            { label: "Proton Pass", slug: "providers/protonpass" },
            {
              label: "Passbolt",
              slug: "providers/passbolt",
            },
            { label: "LastPass", slug: "providers/lastpass" },
            {
              label: "Dashlane",
              slug: "providers/dashlane",
            },
            { label: "1Password", slug: "providers/onepassword" },
            {
              label: "Keeper Secrets Manager",
              slug: "providers/keeper",
            },
            {
              label: "Doppler",
              slug: "providers/doppler",
            },
            {
              label: "Gopass",
              slug: "providers/gopass",
            },
            {
              label: "Google Cloud Secret Manager",
              slug: "providers/gcsm",
            },
            {
              label: "AWS Secrets Manager",
              slug: "providers/awssm",
            },
            {
              label: "AWS Parameter Store",
              slug: "providers/awsps",
            },
            {
              label: "Scaleway Secret Manager",
              slug: "providers/scaleway",
            },
            {
              label: "Tailscale Setec",
              slug: "providers/setec",
            },
            {
              label: "Vault",
              slug: "providers/vault",
            },
            {
              label: "Bitwarden Password Manager",
              slug: "providers/bw",
            },
            {
              label: "OpenBao",
              slug: "providers/openbao",
            },
            {
              label: "Bitwarden Secrets Manager",
              slug: "providers/bws",
            },
            {
              label: "BeyondTrust Password Safe",
              slug: "providers/bt-pws",
              badge: { text: "0.19+", variant: "note" },
            },
            {
              label: "Azure Key Vault",
              slug: "providers/akv",
            },
            {
              label: "Azure App Configuration",
              slug: "providers/aac",
            },
            {
              label: "Infisical",
              slug: "providers/infisical",
            },
            {
              label: "age",
              slug: "providers/age",
            },
            {
              label: "SOPS",
              slug: "providers/sops",
            },
            {
              label: "Kubernetes",
              slug: "providers/kubernetes",
            },
          ],
        },
        {
          label: "Integrations",
          items: [
            {
              label: "Git credentials",
              slug: "integrations/git",
            },
            {
              label: "Docker credentials",
              slug: "integrations/docker",
            },
            {
              label: "Cargo credentials",
              slug: "integrations/cargo",
            },
            {
              label: "AWS credentials",
              slug: "integrations/aws",
            },
            {
              label: "Terraform credentials",
              slug: "integrations/terraform",
            },
            {
              label: "Cloudflare Wrangler",
              slug: "integrations/wrangler",
            },
            {
              label: "Claude Code",
              slug: "integrations/claude-code",
            },
            {
              label: "Codex",
              slug: "integrations/codex",
            },
            {
              label: "Pi coding agent",
              slug: "integrations/pi",
            },
            {
              label: "Adding an Integration",
              slug: "integrations/adding",
            },
          ],
        },
        {
          label: "SDK",
          items: [
            {
              label: "Overview",
              slug: "sdk/overview",
            },
            { label: "Rust", slug: "sdk/rust" },
            {
              label: "Python",
              slug: "sdk/python",
            },
            {
              label: "Go",
              slug: "sdk/go",
            },
            {
              label: "Ruby",
              slug: "sdk/ruby",
            },
            {
              label: "Node.js",
              slug: "sdk/nodejs",
            },
            {
              label: "Haskell",
              slug: "sdk/haskell",
            },
            {
              label: "PHP",
              slug: "sdk/php",
            },
            {
              label: "C#",
              slug: "sdk/csharp",
            },
            {
              label: "Swift",
              slug: "sdk/swift",
            },
            {
              label: "JVM",
              slug: "sdk/jvm",
            },
            {
              label: "Elixir",
              slug: "sdk/elixir",
            },
          ],
        },
        {
          label: "CI",
          items: [
            { label: "GitHub Actions", slug: "ci/github-actions" },
          ],
        },
        {
          label: "Reference",
          items: [
            { label: "Configuration", slug: "reference/configuration" },
            { label: "CLI Commands", slug: "reference/cli" },
            { label: "Providers", slug: "reference/providers" },
            {
              label: "Provider credentials",
              slug: "reference/provider-credentials",
            },
            {
              label: "IPC protocols",
              items: [
                {
                  label: "Architecture",
                  slug: "reference/ipc-architecture",
                },
                {
                  label: "Wire protocol",
                  slug: "reference/ipc-wire",
                },
                {
                  label: "Resolution protocol",
                  slug: "reference/resolver-protocol",
                },
                {
                  label: "Provider protocol",
                  slug: "reference/provider-protocol",
                },
              ],
            },
          ],
        },
        {
          label: "Development",
          items: [
            {
              label: "Design Principles",
              slug: "development/design-principles",
            },
            {
              label: "Adding a Provider",
              slug: "development/adding-providers",
            },
            {
              label: "Adding an SDK",
              slug: "development/sdks",
            },
            {
              label: "Implementing IPC",
              slug: "development/ipc-implementation",
            },
          ],
        },
      ],
    }),
  ],
});
