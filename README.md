# wormhook

wormhook stops Claude Code from running package-manager, Node, and Python commands on a machine or repo that carries a known supply-chain worm, such as Shai-Hulud. It scans local files and makes no network calls.

It blocks only on indicators tied to a published campaign. Generic suspicious code, such as a download piped to a shell, gets a warning. It never blocks a prompt, so you can always ask Claude to investigate.

```sh
claude plugin marketplace add notambourine/agent-plugins
claude plugin install wormhook@notambourine --scope user
```

You need Bash and `jq`; without `jq`, scans are off. Installing `rg` makes scans faster.

## Read the result

| Result | Meaning | What to do |
| --- | --- | --- |
| 🚨 | A file matches a known campaign | Stop installing and running code. Ask Claude to investigate, then follow the steps in the finding. |
| 🟡 | A generic pattern matched, or part of the scan did not finish | Read the named file or fix the scan. Nothing is blocked. |
| 🟢 | No known indicators | Carry on, but do not treat the code as proven safe. |

A blocked command stays blocked while the matching file is in place. Removing the file does not undo what it already ran, so rotate any credentials the finding names.

## When it scans

Every scan covers persistence locations (startup items, git hooks, and agent and editor configuration) and JavaScript/TypeScript source. Some triggers add more:

| Trigger | Also scans | On a 🚨 match |
| --- | --- | --- |
| Before a JavaScript package-manager or runtime command | `node_modules` if stale, except before an install | Blocks the command |
| Before a Python, pip, pipx, or uv command | Python environments | Blocks the command |
| On each prompt | Nothing more | Warns you and Claude; the turn continues |
| After an install or git update | `node_modules` after a JavaScript install or if stale; Python environments after a Python install | Warns |
| At session start | `node_modules` if stale, Python environments, and wormhook's own health | Warns |

Prompts show nothing unless a known campaign matches or the scan was incomplete.

If Socket Firewall (`sfw`) is on your `PATH`, these hooks leave `node_modules` to it. Set `WORMHOOK_DEPS=1` to scan it anyway.

## Cover work outside Claude Code

Run `/wormhook-setup` in Claude Code to choose any of these. Each is optional and reversible.

- The `wormhook-scan` command scans on demand.
- A global git hook warns after a pull, merge, rebase, or checkout. Your repositories' own hooks still run.
- A background sweep scans your repos every hour on macOS and notifies you of findings.
- A shell guard blocks `npm`, `pnpm`, `yarn`, `bun`, and `npx` on a 🚨 match. `command npm` and direct binaries bypass it.

```sh
wormhook-scan ~/code/              # every repo under a path, without node_modules
wormhook-scan --deps ~/code/app    # add node_modules if stale
wormhook-scan --deep ~/code/app    # add node_modules and force the scan
wormhook-scan --persistence        # only machine-wide persistence
wormhook-scan status               # what is installed
```

With no path, it scans `$WORMHOOK_SCAN_ROOTS` or the roots in `~/.config/wormhook/scan-roots`, which `wormhook-scan config --init` creates. Globs in that file cannot contain spaces. Exit codes are `0` for no known indicators, `1` for a 🚨 match, and `2` for a 🟡 result or invalid input.

### Gate pull requests

Install dependencies first if you want them scanned, pin a release commit, and make the check required in branch protection.

```yaml
- uses: notambourine/wormhook@<sha>
  with:
    fail-on: critical
```

`critical`, the default, fails only on a 🚨 match. `degraded` also fails on 🟡, so a legitimate `curl | sh` in an install script or an unfinished scan will fail the check.

## Know what it can miss

- **New or rewritten malware.** wormhook matches known indicators. The plugin description lists the campaigns, and startup warns when the signatures are old.
- **Some files.** Source scans skip build output such as `dist/`. Python coverage is limited to startup and persistence files, and PHP and Rust are not scanned as source.
- **A dependency overwritten in place.** Hooks rescan `node_modules` when wormhook, the lockfile, or the directory layout changes, or after 24 hours. Until then they can miss an edited file. `wormhook-scan --deps` looks for changed files, and `--deep` rescans everything.
- **A prompt scan that runs too long.** Claude Code kills it silently. The next prompt or session start tells you that turn was not scanned.
- **Tampering with wormhook itself,** and processes that are already running.

Use it alongside registry and runtime defenses.

## Change the defaults

| Setting | Effect |
| --- | --- |
| `WORMHOOK_QUARANTINE=1` or `--quarantine` | Renames exact-match persistence files and removes their permissions. Restore the name and permissions to undo it. Symlinks and pattern matches are only reported. |
| `WORMHOOK_T2_TTL_HOURS` | Hours before `node_modules` is rescanned regardless of changes. Default 24. |
| `WORMHOOK_T2_TIMEOUT` | Seconds allowed for each `node_modules` scan step. Default 20, or 600 in `wormhook-scan` sweeps. |
| `WORMHOOK_CONFIG` | Path to the scan-roots file. |
| `WORMHOOK_DOCTOR_QUIET=1` | Marks optional health warnings as acknowledged (⚪). Each warning also names its own switch. The missing-`jq` alarm always shows. |

Quarantine logs and the scan cache are in `~/.cache/notambourine/malware-scan/`. Both default paths follow `XDG_CONFIG_HOME` and `XDG_CACHE_HOME`.

MIT · [NoTambourine](https://notambourine.com)
