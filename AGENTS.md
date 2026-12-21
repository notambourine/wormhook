# Maintain wormhook

wormhook interrupts people only when a known campaign is on their machine. A false block teaches them to turn it off, and a hidden gap teaches them to trust it too much. When rules compete, keep blocks precise, incomplete coverage visible, and detection local.

```
Detection and signatures   scripts/ - the engine decides, adapters only relay its verdict
Event wiring               hooks/ - one registered object per event
Health checks              scripts/doctor/ - does this scanner work, and is it current
Campaign updates           .claude/skills/ - follow it for every advisory review
```

## Block only on proof

- Block only on an indicator that a primary source ties to a campaign. Generic code patterns warn.
- Block only in PreToolUse. Never block a prompt, because the user needs Claude to investigate. Report prompt findings as context and stay silent otherwise.
- Never call a scan clean. Say it found no known indicators.
- Quarantine stays opt-in, reversible, and exact-match-only, and preserves symlink targets. Never kill, unload, or delete anything.

## Show every gap

- Fail open in interactive hooks, but report missing signatures, failed scans, and timeouts.
- Never cache or time out persistence and source scans. Never cache an incomplete result. Engine or signature changes invalidate the dependency cache.
- Leave Bash hooks unfiltered, because the engine decides which commands matter. It must still see through compound commands, environment prefixes, directory options, target directories, and workspace lifecycle scripts.
- Adapters exit 0 for no known indicators, 1 for findings, and 2 for review needed or incomplete coverage. Git hooks advise, shell guards block only on 1, and the Action needs branch protection to gate a merge.

## Treat scanned content as hostile

- Pass untrusted values through `jq --arg`.
- Never run an interpreter to discover startup files, because it could execute them.
- Source shared helpers; never execute them.

## Leave the user's machine as you found it

- Installers are opt-in, idempotent, reversible, and non-clobbering. Preserve existing git hooks and hook paths, and escape plist values.
- Launchers survive upgrades: resolve the installed-plugin manifest first, then the pointer file. Bake the config path into launchd launchers, and remove a legacy symlink before copying over it.
- Shell guards load after version managers, compose with Socket Firewall, and never wrap `node`.
- Discover repositories beneath scan roots and prune dependencies. Honor literal mode and per-machine config.

## Keep health checks about this scanner

- Each check is one executable script with one SessionStart command. It prints at most one JSON object and is silent when healthy or inapplicable. General security advice does not belong here.
- The dependency check runs first and prints the missing-`jq` alarm before sourcing helpers, which need `jq`. Nothing can silence that alarm. Other acknowledged findings show as ⚪, never hidden.

## Shell traps

- Support macOS Bash 3.2. An apostrophe in a heredoc inside command substitution breaks its parser.
- Signature regexes must work in both Bash and Zsh.
- Helpers in generated shell code need a double underscore. Claude's shell snapshot drops single-underscore functions, which breaks `npm`.
- Generated hooks must not contain dropper tokens, or the scanner flags its own hook.
- When you change a generator, check the shell code it emits.

## Ship

- Bump the plugin version for any behavior change, including the setup command, or installed copies never receive it.
- Leave CI-covered checks to CI. Run them locally only to reproduce a fix or verify macOS compatibility.
- Change the signature review date only after checking advisories.
- User guidance goes in the README, campaign coverage in the plugin description, and advisory links beside the signatures. Repo-wide maintainer rules go here, and the campaign procedure stays in its skill.
- Publish through the existing `notambourine/agent-plugins` marketplace row; never add a marketplace here.
- Schema validation may show only the warning about this file at the plugin root.
