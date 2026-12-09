# Environment variables

`hlock` reads these variables.

## Project and harness

| Variable | Default | Description |
|---|---|---|
| `HLOCK_MANIFEST` | the nearest `harness.toml` | Same as `-m/--manifest` |
| `HLOCK_LOCKFILE` | `harness.lock` next to the manifest | Same as `--lock` |
| `HLOCK_TRUST_SYMLINK` | unset | `1` (or `true`, `yes`, `on`): same as `--trust-symlink`. The Python API reads it too, until `set_trust_symlinks()` is called |
| `HLOCK_HARNESS` | unset | Target harness, between `--harness` and `[target] harness` in precedence. See [Harnesses](../guides/harnesses.md#target-a-harness). |
| `HLOCK_PROFILE_PATH` | unset | Extra profile directories (`:`-separated). See [Harness profiles](../guides/harness-profiles.md). |
| `HLOCK_APP_DIRS` | `/Applications`, `~/Applications` | Where hlock looks for [desktop app](../guides/harnesses.md#desktop-apps) bundles on macOS (`:`-separated) |
| `HLOCK_OS` | this machine's | The OS profiles are read for (`macos`, `linux`, `windows`): where `{app-config}` points, and which install methods and app paths apply. For tests |
| `HLOCK_APPS_RUNNING` | unset (hlock asks `pgrep`) | The desktop apps to treat as running, by id (`claude-desktop,vscode`); empty for none. For tests |
| `HLOCK_SECRET_*` | unset | Values for secret placeholders in a pinned lock. They take precedence over the secrets file and the keychain. See [Secrets](../guides/secrets.md). |
| `HLOCK_SECRETS_FILE` | `~/.config/hlock/secrets.toml` | Where secret references live. See [Secrets](../guides/secrets.md#reference-a-password-manager). |
| `HLOCK_KEYCHAIN` | on | `0` stops hlock from reading or writing the OS keychain |
| `HLOCK_HOME` | `~/.hlock` | hlock's per-user directory: [pulled](../guides/pull.md) locks in `pulls/`, their isolated roots in `env/`, the shared git cache for [dependencies](../guides/dependencies.md) in `cache/git/`, and the [executables you've approved](../guides/audit.md#executables) in `trust.toml` |
| `HLOCK_GITHUB_URL` | `https://github.com` | Base URL `github:` and `apm:` sources fetch from (for GitHub Enterprise). See [Pulling someone else's lock](../guides/pull.md#sources). |
| `HLOCK_REGISTRY` | the URL `hlock login` saved | The [registry](../guides/registry.md) `push`, `search`, `whoami` and `pull NAMESPACE/NAME` use |
| `HLOCK_REGISTRY_TOKEN` | the keychain, else `~/.hlock/credentials.toml` | The registry token, for CI |
| `HLOCK_UNION_CONFIG` | `./.flyte/config.yaml`, then `~/.flyte/config.yaml` | A path to the flyte `config.yaml` a [`union:` [push/pull](../guides/union.md) uses to find its store, before the `--config` flag |
| `FLYTE_API_KEY` | — | The [Union API key](../guides/union.md#logging-in-the-union-api-key) (`base64` of `endpoint:client_id:client_secret:org`) a `union:` push/pull authenticates with |
| `HLOCK_NPM_REGISTRY` | `https://registry.npmjs.org` | The npm registry `npm:` MCP servers resolve against |
| `HLOCK_PYPI_URL` | `https://pypi.org` | The package index `pypi:` MCP servers resolve against |
| `HLOCK_GITLAB_URL` | `https://gitlab.com` | Base URL `gitlab:` sources fetch from (for a self-hosted GitLab) |
| `HLOCK_META_MANIFEST` | `harness.meta.toml` next to the lock | The [meta harness](../guides/meta.md)'s manifest |
| `HLOCK_META_LOCK` | `harness.meta.lock` next to the lock | The meta harness's lock |
| `HLOCK_JUDGE_AUTO` | on | `0` stops hlock from picking a judge (Kev on a local Ollama or Ollaya, or Jev with `TYPESAFE_API_KEY`) when none is set |
| `HLOCK_BIN` | the `hlock` on `PATH` | The command the hooks `sync` writes for [decision models](../guides/deciders.md) run, and the one an optimizer is told to call for `hlock tune eval` |
| `HLOCK_DECIDE_VERBOSE` | unset | `1` makes `hlock decide hook` say what it decided on stderr |
| `HLOCK_DECIDE_LOCK` | set for code harnesses | The lock whose deciders `ctx.decide` and `hlock decide hook --format plugin` ask |
| `TYPESAFE_API_KEY`, `TYPESAFE_BASE_URL` | unset | TypeSafe's key and endpoint, for `typesafe:` deciders |
| `OLLAYA_HOST`, `OLLAYA_API_KEY` | `127.0.0.1:11435` | Where Ollaya serves `ollaya:` deciders, and its key if it has one |
| `HLOCK_NO_SANDBOX` | unset | `1` runs without the lock's [sandbox](../guides/sandbox.md), like `--no-sandbox`. Ignored inside an hlock sandbox |
| `HLOCK_IN_SANDBOX` | set inside a sandbox | Marks a sandboxed run, so a nested hlock ignores `HLOCK_NO_SANDBOX`. Don't set it yourself |
| `HLOCK_SANDBOX_FILE` | `~/.config/hlock/sandbox.toml` | Where your [sandbox runners](../guides/sandbox.md#define-your-own-runner) are defined |
| `HLOCK_META_RESTORE` | set by `hlock meta run` | Inside a meta harness session: the config variables isolation changed, with their original values. `hlock` commands put them back. Don't set it yourself. |

The variables below are used by hlock's Python worker (the `local` and `flyte`
[backends](../guides/backends.md), and Python backends you add); the `offline` backend
ignores them.

## Worker

| Variable | Default | Description |
|---|---|---|
| `HL_PYTHON` | the interpreter running `hlock` | Interpreter the Rust core uses to launch the worker, and the default for [code harnesses](../guides/harnesses.md#how-hlock-runs-a-code-harness). Point it at one with `hlock` installed. |
| `HLOCK_FLYTE_HLOCK` | `hlock==<this version>` | What the [`flyte` backend](../guides/backends.md#flyte)'s task images install: a pip requirement, or the path of a Linux wheel of an unreleased build |
| `HLOCK_WORKER_TIMEOUT` | `3600` | Seconds one work item may take on a backend process (the worker, or a command backend) before hlock stops it, and what it started, and reports a timeout |

## LLM calls

Set these to call a real model through any OpenAI-compatible endpoint. Without
`HL_LLM_BASE_URL`, the worker runs `reference:…` candidates on a deterministic offline
reference LLM, and fails any other candidate before it runs (see
[What a `local` trial is](../guides/backends.md#what-a-local-trial-is)).

| Variable | Default | Description |
|---|---|---|
| `HL_LLM_BASE_URL` | unset | Base URL of an OpenAI-compatible API, e.g. `http://localhost:8000/v1` |
| `HL_LLM_MODEL` | unset | Model name to request for `reference:…` candidates; other candidates request their own model |
| `HL_LLM_API_KEY` | unset | API key, if the endpoint needs one |
| `HL_LLM_MAX_TOKENS` | `4096` | Most tokens a completion may use: a trial's, and those `tune` makes to draft prompts, synthesize data, judge, and propose edits. A reasoning model's thinking counts too, so raise it for one that thinks at length; trials that [run out before answering](../guides/backends.md#out-of-tokens) are counted and reported. It's a cap, so a model that answers in a few tokens costs no more |
| `HL_LLM_TIMEOUT` | `120` | Seconds to wait for each completion |

## Fine-tuning

Used by `hlock tune --depth ft` and `--depth full`.

| Variable | Default | Description |
|---|---|---|
| `HL_FT_BASE_MODEL` | `Qwen/Qwen2-0.5B` | Base model for LoRA fine-tuning |
| `HL_FT_STEPS` | `3` | Training steps |
| `HL_GPU_COST_PER_H` | `2.0` | GPU price per hour in USD, used for cost evidence |

## Output

| Variable | Description |
|---|---|
| `NO_COLOR` | Any value turns off colored CLI output |

`hlock backend status` shows which of these are set. API keys are reported as set or
unset, never printed.
