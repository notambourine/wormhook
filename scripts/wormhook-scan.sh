#!/bin/bash
set -uo pipefail

# path_helper runs only in login shells, so launchd jobs never see /etc/paths.d.
# Append, never prepend: a system binary of the same name keeps priority.
for _p in /opt/homebrew/bin /usr/local/bin; do
  case ":$PATH:" in *":$_p:"*) : ;; *) [[ -d "$_p" ]] && PATH="$PATH:$_p" ;; esac
done
unset _p

command -v jq >/dev/null 2>&1 || { echo "wormhook-scan: jq required (brew install jq)" >&2; exit 2; }

SOURCE="${BASH_SOURCE[0]}"
while [[ -h "$SOURCE" ]]; do
  _dir="$(cd -P "$(dirname "$SOURCE")" >/dev/null 2>&1 && pwd)"
  SOURCE="$(readlink "$SOURCE")"
  [[ "$SOURCE" != /* ]] && SOURCE="$_dir/$SOURCE"
done
SCRIPT_DIR="$(cd -P "$(dirname "$SOURCE")" >/dev/null 2>&1 && pwd)"
SELF="$SCRIPT_DIR/$(basename "$SOURCE")"
ENGINE="$SCRIPT_DIR/wormhook.sh"

_die() { echo "wormhook-scan: $1" >&2; exit "${2:-1}"; }
[[ -r "$ENGINE" ]] || _die "engine not found next to this script ($ENGINE)" 2
# shellcheck source=scripts/wormhook-const.sh disable=SC1091
. "$SCRIPT_DIR/wormhook-const.sh" 2>/dev/null || _die "constants not found ($SCRIPT_DIR/wormhook-const.sh)" 2
LABEL="$WORMHOOK_LAUNCHD_LABEL"

readonly EXIT_OK=0 EXIT_CRIT=1 EXIT_DEGRADED=2

CONFIG="${WORMHOOK_CONFIG:-${XDG_CONFIG_HOME:-$HOME/.config}/wormhook/scan-roots}"
# Bake in the config path: launchd may omit the XDG_CONFIG_HOME used during installation.
PATHFILE="${XDG_CONFIG_HOME:-$HOME/.config}/wormhook/install-path"
SAMPLE="$SCRIPT_DIR/wormhook-scan.conf.sample"
SWEEP_LOG="${WORMHOOK_LOG:-$HOME/Library/Logs/wormhook-sweep.log}"

_scan_one() {  # $1=dir  $2=fast|deep|nodeps
  local dir="$1" mode="$2" payload
  dir=$(cd "$dir" 2>/dev/null && pwd -P) || {
    jq -nc --arg d "$1" '{verdict:"yellow",systemMessage:("🟡 [wormhook-scan] cannot scan directory: " + $d)}'
    return "$EXIT_DEGRADED"
  }
  local deep="" nodeps=""
  case "$mode" in deep) deep=1 ;; nodeps) nodeps=1 ;; esac
  payload=$(jq -nc --arg c "$dir" '{cwd:$c,hook_event_name:"SessionStart"}')
  printf '%s' "$payload" | WORMHOOK_DEEP="$deep" WORMHOOK_NO_DEPS="$nodeps" WORMHOOK_DEPS=1 bash "$ENGINE" 2>/dev/null
}
_glyph() {  # stdin: engine JSON -> 🟢/🟡/🚨
  local g
  g=$(jq -r '
    (.verdict // "") as $v
    | if   $v=="red"    then "🚨"
      elif $v=="yellow" then "🟡"
      elif $v=="green"  then "🟢"
      else "🟡" end' 2>/dev/null)
  case "$g" in "🚨"|"🟡"|"🟢") printf '%s' "$g" ;; *) printf '🟡' ;; esac
}
_titles() {  # finding titles, one per line
  jq -r '(.findings // []) | .[] | .title' 2>/dev/null
}

# Include the body so a global finding cannot hide a different path with the same title.
_keys() { jq -r '(.findings // []) | .[] | (.title + "\u001f" + .body) | @base64' 2>/dev/null; }
_detail() { jq -r '.hookSpecificOutput.additionalContext // .systemMessage // ""' 2>/dev/null; }
_systemmsg() { jq -r '.systemMessage // ""' 2>/dev/null; }
_render_verdict() {  # $1=engine JSON  $2=quiet(0/1)  -> echoes, returns EXIT_*
  local out="$1" quiet="$2" glyph; glyph=$(printf '%s' "$out" | _glyph)
  case "$glyph" in
    "🚨") [[ "$quiet" == 1 ]] || printf '%s' "$out" | _detail; return "$EXIT_CRIT" ;;
    "🟡") [[ "$quiet" == 1 ]] || printf '%s' "$out" | _systemmsg; return "$EXIT_DEGRADED" ;;
    *)    [[ "$quiet" == 1 ]] || printf '%s' "$out" | _systemmsg; return "$EXIT_OK" ;;
  esac
}
_notify() {  # title, message — argv-passed (never interpolated into AppleScript)
  command -v osascript >/dev/null 2>&1 || return 0
  osascript -e 'on run argv' -e 'display notification (item 2 of argv) with title (item 1 of argv)' \
    -e 'end run' "$1" "$2" >/dev/null 2>&1 || true
}

# Config globs are word-split and cannot contain spaces.
_expand_into() {  # appends existing dirs from a glob/path line to the global BASES[]
  local raw="$1" g; raw="${raw/#\~/$HOME}"
  set +f
  for g in $raw; do [[ -d "$g" ]] && BASES+=("$g"); done
}
_read_config_lines() {
  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%%#*}"
    line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
    [[ -n "$line" ]] && _expand_into "$line"
  done < "$CONFIG"
}
_discover_repos() {  # $1=base -> repo roots, one per line
  find "$1" -maxdepth "${WORMHOOK_DEPTH:-4}" -name node_modules -prune \
    -o -name .git -prune -print 2>/dev/null | while IFS= read -r g; do printf '%s\n' "${g%/.git}"; done
}
_collect_targets() {  # $1=base
  local base="${1%/}" found=0 r
  if [[ -e "$base/.git" ]]; then TARGETS+=("$base"); return; fi
  while IFS= read -r r; do [[ -n "$r" ]] && { TARGETS+=("$r"); found=1; }; done < <(_discover_repos "$base")
  [[ "$found" == 1 ]] && return
  case "${base##*/}" in
    node_modules|.git|dist|build|.next|.output|vendor|.cache)
      echo "wormhook-scan: no repos under $base — skipping (dependency/build dir)" >&2; return ;;
  esac
  TARGETS+=("$base")
}

cmd_scan() {
  # A sweep has no one waiting on it: let a cold tree finish and afford the per-file walk.
  export WORMHOOK_T2_TIMEOUT="${WORMHOOK_T2_TIMEOUT:-600}" WORMHOOK_T2_FILES="${WORMHOOK_T2_FILES:-1}"
  local mode=nodeps quiet=0 notify=0 json=0 persistence=0 literal=0 logfile=""
  BASES=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --deep) mode=deep ;;
      --deps) mode=fast ;;
      --fast) mode=nodeps ;;
      --persistence) persistence=1 ;;
      --literal) literal=1 ;;
      --quarantine) export WORMHOOK_QUARANTINE=1 ;;
      -q|--quiet-if-clean) quiet=1 ;;
      --notify) notify=1 ;;
      --json) json=1 ;;
      --log) shift; logfile="${1:-}" ;;
      --log=*) logfile="${1#--log=}" ;;
      -h|--help) cmd_help; return 0 ;;
      --) shift; while [[ $# -gt 0 ]]; do [[ -d "$1" ]] && BASES+=("$1"); shift; done; break ;;
      -*) _die "unknown scan flag: $1" 2 ;;
      *) [[ -d "$1" ]] && BASES+=("$1") || echo "wormhook-scan: skipping non-dir: $1" >&2 ;;
    esac
    shift
  done

  # An empty project separates machine findings from per-repo findings for deduplication.
  local gtmp gout gdetail global_titles global_keys global_glyph
  gtmp=$(mktemp -d) || _die "cannot create persistence scan directory" 2
  gout=$(_scan_one "$gtmp" fast)
  rmdir "$gtmp" 2>/dev/null || command rm -rf "$gtmp" 2>/dev/null
  global_titles=$(printf '%s' "$gout" | _titles)
  global_keys=$(printf '%s' "$gout" | _keys)
  gdetail=$(printf '%s' "$gout" | _detail)
  global_glyph=$(printf '%s' "$gout" | _glyph)
  local had_global=0; [[ -n "$global_titles" ]] && had_global=1

  if [[ "$persistence" == 1 ]]; then
    if [[ "$had_global" == 1 ]]; then
      printf '\n🚨 wormhook-scan: machine persistence detected\n\n%s\n' "$gdetail"
      [[ "$notify" == 1 ]] && _notify "wormhook: persistence detected" "$(printf '%s' "$global_titles" | head -n1)"
      [[ -n "$logfile" ]] && printf '%s  PERSISTENCE: %s\n' "$(date '+%Y-%m-%dT%H:%M:%S')" "$(printf '%s' "$global_titles" | tr '\n' ';')" >> "$logfile"
      return "$EXIT_CRIT"
    fi
    if [[ "$global_glyph" != "🟢" ]]; then
      printf '%s\n' "${gdetail:-🟡 [wormhook-scan] persistence scan returned no valid verdict}"
      [[ -n "$logfile" ]] && printf '%s  persistence degraded\n' "$(date '+%Y-%m-%dT%H:%M:%S')" >> "$logfile"
      return "$EXIT_DEGRADED"
    fi
    [[ "$quiet" == 1 ]] || printf '🟢 [wormhook-scan] no known machine persistence artifacts\n'
    [[ -n "$logfile" ]] && printf '%s  persistence clean\n' "$(date '+%Y-%m-%dT%H:%M:%S')" >> "$logfile"
    return "$EXIT_OK"
  fi

  if [[ ${#BASES[@]} -eq 0 ]]; then
    if [[ -n "${WORMHOOK_SCAN_ROOTS:-}" ]]; then
      local r; for r in $WORMHOOK_SCAN_ROOTS; do _expand_into "$r"; done
    elif [[ -r "$CONFIG" ]]; then
      _read_config_lines
    else
      _die "no paths given and no config at $CONFIG (run: wormhook-scan config --init)" 2
    fi
  fi
  [[ ${#BASES[@]} -eq 0 ]] && _die "no scannable directories resolved" 2

  TARGETS=()
  local b
  if [[ "$literal" == 1 ]]; then
    for b in "${BASES[@]}"; do TARGETS+=("${b%/}"); done
  else
    for b in "${BASES[@]}"; do _collect_targets "$b"; done
  fi
  [[ ${#TARGETS[@]} -eq 0 ]] && _die "no git repos found under the given path(s) (use --literal to scan a non-repo dir)" 2

  local uniq=() seen=() d x dup
  for d in "${TARGETS[@]}"; do
    d="${d%/}"; dup=0
    for x in "${seen[@]:-}"; do [[ "$x" == "$d" ]] && { dup=1; break; }; done
    [[ "$dup" == 0 ]] && { uniq+=("$d"); seen+=("$d"); }
  done
  ROOTS=("${uniq[@]}")

  local n=${#ROOTS[@]} g=0 y=0 r=0 i=0
  local P_GLYPH=() P_DISP=() P_TAIL=() P_DETAIL=() NDJSON=""
  for d in "${ROOTS[@]}"; do
    i=$((i+1))
    local out glyph disp tail rtitles rkeys localflag k
    out=$(_scan_one "$d" "$mode")
    glyph=$(printf '%s' "$out" | _glyph)
    disp="${d/#$HOME/~}"
    rtitles=""
    [[ "$glyph" == "🚨" || "$json" == 1 ]] && rtitles=$(printf '%s' "$out" | _titles)
    localflag=0
    if [[ "$glyph" == "🚨" ]]; then
      rkeys=$(printf '%s' "$out" | _keys)
      if [[ -z "$rkeys" ]]; then
        localflag=1
      else
        while IFS= read -r k; do
          [[ -z "$k" ]] && continue
          printf '%s\n' "$global_keys" | grep -Fxq "$k" || localflag=1
        done <<<"$rkeys"
      fi
    elif [[ "$glyph" == "🟡" ]]; then
      localflag=1
    fi
    [[ "$glyph" == "🚨" && "$localflag" == 0 ]] && glyph="🟢"
    tail=$(printf '%s' "$rtitles" | head -n1)
    [[ -n "$tail" ]] || tail=$(printf '%s' "$out" | _systemmsg | sed 's/^🟡 \[wormhook\] //; s/^🟢 \[wormhook\] //' | head -n1)

    case "$glyph" in
      "🚨") r=$((r+1)); P_DETAIL+=("$disp"$'\x1f'"$(printf '%s' "$out" | _detail)") ;;
      "🟡") y=$((y+1)) ;;
      *)    g=$((g+1)) ;;
    esac
    P_GLYPH+=("$glyph"); P_DISP+=("$disp"); P_TAIL+=("$tail")
    if [[ "$json" == 1 ]]; then
      NDJSON+="$(jq -nc --arg p "$d" --arg s "$glyph" --argjson f "$(printf '%s' "$rtitles" | jq -Rsc 'split("\n")|map(select(length>0))')" '{path:$p,status:$s,findings:$f}')"$'\n'
    fi
  done

  if [[ "$json" == 1 ]]; then
    printf '%s' "$NDJSON" | jq -s --arg status "$global_glyph" --argjson global "$(printf '%s' "$global_titles" | jq -R . | jq -sc .)" '{global_persistence:$global,global_status:$status,repos:.}'
    [[ "$r" -gt 0 || "$had_global" == 1 ]] && return "$EXIT_CRIT"
    [[ "$y" -gt 0 || "$global_glyph" == "🟡" ]] && return "$EXIT_DEGRADED"
    return "$EXIT_OK"
  fi

  local any_finding=0; [[ "$r" -gt 0 || "$y" -gt 0 || "$had_global" == 1 || "$global_glyph" == "🟡" ]] && any_finding=1
  if [[ "$quiet" == 1 && "$any_finding" == 0 ]]; then
    [[ -n "$logfile" ]] && printf '%s  clean (%d repos, %s)\n' "$(date '+%Y-%m-%dT%H:%M:%S')" "$n" "$mode" >> "$logfile"
    return "$EXIT_OK"
  fi

  if [[ "$quiet" == 0 ]]; then
    printf '\nwormhook-scan · %s · %d repo(s)\n\n' "$mode" "$n"
    for ((i=0; i<${#P_GLYPH[@]}; i++)); do
      if [[ "${P_GLYPH[$i]}" == "🟢" ]]; then
        printf '  %s %s\n' "${P_GLYPH[$i]}" "${P_DISP[$i]}"
      else
        printf '  %s %-34s %s\n' "${P_GLYPH[$i]}" "${P_DISP[$i]}" "${P_TAIL[$i]}"
      fi
    done
    printf '\n%d scanned · %d 🟢 · %d 🟡 · %d 🚨\n' "$n" "$g" "$y" "$r"
  fi

  if [[ "$had_global" == 1 ]]; then
    printf '\n🚨 MACHINE PERSISTENCE — affects every repo on this machine\n\n%s\n' "$gdetail"
  elif [[ "$global_glyph" == "🟡" ]]; then
    printf '\n%s\n' "${gdetail:-🟡 [wormhook-scan] persistence scan returned no valid verdict}"
  fi
  for x in "${P_DETAIL[@]:-}"; do
    [[ -z "$x" ]] && continue
    printf '\n🚨 %s\n%s\n' "${x%%$'\x1f'*}" "${x#*$'\x1f'}"
  done

  if [[ -n "$logfile" ]]; then
    printf '%s  %d repos · %d green %d yellow %d red%s\n' "$(date '+%Y-%m-%dT%H:%M:%S')" \
      "$n" "$g" "$y" "$r" "$([[ "$had_global" == 1 ]] && printf ' · MACHINE-PERSISTENCE')" >> "$logfile"
    for ((i=0; i<${#P_GLYPH[@]}; i++)); do
      [[ "${P_GLYPH[$i]}" == "🟢" ]] && continue
      printf '    %s %s  %s\n' "${P_GLYPH[$i]}" "${P_DISP[$i]}" "${P_TAIL[$i]}" >> "$logfile"
    done
  fi
  if [[ "$notify" == 1 && "$any_finding" == 1 ]]; then
    _notify "wormhook: $r critical, $y degraded" "$([[ "$had_global" == 1 ]] && printf 'MACHINE PERSISTENCE + ')$n repos scanned"
  fi

  [[ "$r" -gt 0 || "$had_global" == 1 ]] && return "$EXIT_CRIT"
  [[ "$y" -gt 0 || "$global_glyph" == "🟡" ]] && return "$EXIT_DEGRADED"
  return "$EXIT_OK"
}

_shq() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }

# Keep the launcher stable: changing its identity triggers macOS background-item alerts.
_cli_launcher() {  # -> launcher text on stdout
  printf '#!/usr/bin/env bash\n'
  printf '# wormhook-scan launcher, written by wormhook-scan install-cli. Do not edit:\n'
  printf '# a rewrite re-alerts macOS about every LaunchAgent that execs this path.\n'
  printf '_wh_pathfile=%s\n' "$(_shq "$PATHFILE")"
  # Prefer the manifest so plugin updates take effect without reinstalling the launcher.
  cat <<'SHIM'
_wh_root=$(jq -r '[.plugins | to_entries[] | select(.key | startswith("wormhook@"))
  | .value[]? | .installPath? | strings] | .[0] // ""' \
  "$HOME/.claude/plugins/installed_plugins.json" 2>/dev/null)
[ -r "$_wh_root/scripts/wormhook-scan.sh" ] || _wh_root=$(cat "$_wh_pathfile" 2>/dev/null)
[ -r "$_wh_root/scripts/wormhook-scan.sh" ] || {
  echo "wormhook-scan: no install found — re-run install-cli from the plugin" >&2; exit 2; }
exec bash "$_wh_root/scripts/wormhook-scan.sh" "$@"
SHIM
}
cmd_install_cli() {
  local bindir="$HOME/.local/bin" root n f tmp wrote=0
  root="$(cd -P "$SCRIPT_DIR/.." >/dev/null 2>&1 && pwd)" || _die "cannot resolve plugin root from $SCRIPT_DIR"
  mkdir -p "$bindir" "$(dirname "$PATHFILE")"
  printf '%s\n' "$root" > "$PATHFILE.tmp.$$" && mv -f "$PATHFILE.tmp.$$" "$PATHFILE"
  tmp="$bindir/.wormhook-cli.tmp.$$"
  _cli_launcher > "$tmp" || { command rm -f "$tmp"; _die "could not write $tmp"; }
  for n in wormhook-scan wormhook; do
    f="$bindir/$n"
    # Remove legacy symlinks before copying; cp would overwrite their targets.
    if [[ -L "$f" ]]; then
      command rm -f "$f"
    elif cmp -s "$tmp" "$f" 2>/dev/null; then
      echo "already current: $f"; continue
    fi
    cp "$tmp" "$f" && chmod +x "$f" && { echo "installed: $f"; wrote=1; } || echo "failed: $f" >&2
  done
  command rm -f "$tmp"
  echo "resolves to: $root  (pointer: $PATHFILE)"
  [[ "$wrote" == 1 ]] && echo "note: macOS may alert once about a background item — the launcher is stable from here."
  case ":$PATH:" in
    *":$bindir:"*) : ;;
    *) echo "note: $bindir is not on \$PATH — add it (e.g. export PATH=\"\$HOME/.local/bin:\$PATH\")" ;;
  esac
}

_xml() { local s="$1"; s="${s//&/&amp;}"; s="${s//</&lt;}"; s="${s//>/&gt;}"; printf '%s' "$s"; }
cmd_install_launchd() {
  local every=3600 paths=() bin noload=0 quarantine=0 deps=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --every) shift; every="${1:-3600}" ;;
      --every=*) every="${1#--every=}" ;;
      --no-load) noload=1 ;;
      --quarantine) quarantine=1 ;;
      --deps) deps=(--deps) ;;
      *) [[ -d "$1" ]] && paths+=("$1") || echo "skipping non-dir: $1" >&2 ;;
    esac
    shift
  done
  [[ "$every" =~ ^[0-9]+$ ]] || _die "--every must be seconds (integer)" 2
  if [[ "$(uname -s)" != "Darwin" ]]; then
    cat <<TXT
wormhook-scan: launchd is macOS-only. On Linux, add a systemd user timer or cron line:

  # crontab -e
  @hourly $SELF scan --deps --quiet-if-clean --notify --log "$SWEEP_LOG"
TXT
    return 0
  fi
  command -v wormhook-scan >/dev/null 2>&1 && bin="$(command -v wormhook-scan)" || bin="$SELF"
  local plist="$HOME/Library/LaunchAgents/$LABEL.plist"
  mkdir -p "$HOME/Library/LaunchAgents" "$(dirname "$SWEEP_LOG")"
  local args=("$bin" scan --quiet-if-clean --notify --log "$SWEEP_LOG")
  [[ ${#deps[@]} -gt 0 ]] && args+=("${deps[@]}")
  # Bash 3.2 rejects empty array expansion under set -u.
  [[ ${#paths[@]} -gt 0 ]] && args+=("${paths[@]}")
  # Reloading an unchanged plist triggers another macOS background-item alert.
  local uid tmp; uid="$(id -u)"; tmp="$plist.tmp.$$"
  { printf '<?xml version="1.0" encoding="UTF-8"?>\n'
    printf '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
    printf '<plist version="1.0"><dict>\n'
    printf '  <key>Label</key><string>%s</string>\n' "$LABEL"
    printf '  <key>ProgramArguments</key><array>\n'
    local a; for a in "${args[@]}"; do printf '    <string>%s</string>\n' "$(_xml "$a")"; done
    printf '  </array>\n'
    printf '  <key>RunAtLoad</key><true/>\n'
    printf '  <key>StartInterval</key><integer>%s</integer>\n' "$every"
    [[ "$quarantine" == 1 ]] && printf '  <key>EnvironmentVariables</key><dict><key>WORMHOOK_QUARANTINE</key><string>1</string></dict>\n'
    printf '  <key>StandardOutPath</key><string>%s</string>\n' "$(_xml "$SWEEP_LOG")"
    printf '  <key>StandardErrorPath</key><string>%s</string>\n' "$(_xml "$SWEEP_LOG")"
    printf '</dict></plist>\n'
  } > "$tmp"
  if command -v plutil >/dev/null 2>&1 && ! plutil -lint "$tmp" >/dev/null 2>&1; then
    command rm -f "$tmp"; _die "generated plist failed plutil -lint: $tmp"
  fi
  if [[ "$noload" == 1 ]]; then mv -f "$tmp" "$plist"; echo "wrote (not loaded): $plist"; return 0; fi
  if cmp -s "$tmp" "$plist" 2>/dev/null && launchctl print "gui/$uid/$LABEL" >/dev/null 2>&1; then
    command rm -f "$tmp"
    echo "already current + loaded: $plist (every ${every}s)"
    echo "log: $SWEEP_LOG"
    return 0
  fi
  mv -f "$tmp" "$plist"
  launchctl bootout "gui/$uid/$LABEL" >/dev/null 2>&1 || true
  if launchctl bootstrap "gui/$uid" "$plist" 2>/dev/null; then
    echo "installed + loaded: $plist (every ${every}s)"
  else
    echo "wrote $plist but launchctl bootstrap failed — load manually:"
    echo "  launchctl bootstrap gui/$uid \"$plist\""
  fi
  echo "log: $SWEEP_LOG"
}
cmd_uninstall_launchd() {
  local plist="$HOME/Library/LaunchAgents/$LABEL.plist"
  launchctl bootout "gui/$(id -u)/$LABEL" >/dev/null 2>&1 || true
  [[ -f "$plist" ]] && { command rm -f "$plist"; echo "removed: $plist"; } || echo "not installed"
}

_hook_block() {
  # Dropper tokens here would make the scanner flag its own installed hook.
  printf '%s\n' "$WORMHOOK_HOOK_MARKER"
  cat <<'BLOCK'
# Added by `wormhook-scan install-git-hook`. Out-of-band on-pull audit; fail-open.
# Forward the hook name + git's args: post-checkout passes <old> <new>, merge/rebase set ORIG_HEAD.
command -v wormhook-scan >/dev/null 2>&1 && wormhook-scan git-hook "$(basename "$0")" "$@" || true
BLOCK
  printf '%s\n' "$WORMHOOK_HOOK_MARKER_END"
}
# Git runs hooks from core.hooksPath alone, so a global path hides every repository's own hooks.
_chain_block() {
  printf '%s\n' "$WORMHOOK_CHAIN_MARKER"
  cat <<'BLOCK'
_wh_local="$(git rev-parse --git-common-dir 2>/dev/null)/hooks/$(basename "$0")"
if [ -x "$_wh_local" ]; then exec "$_wh_local" "$@"; fi
BLOCK
  printf '%s\n' "$WORMHOOK_CHAIN_MARKER_END"
}
_own_hookdir() { printf '%s' "${XDG_CONFIG_HOME:-$HOME/.config}/wormhook/git-hooks"; }
cmd_install_git_hook() {
  local own; own="$(_own_hookdir)"
  local hookdir; hookdir="$(git config --global --get core.hooksPath 2>/dev/null || true)"
  if [[ -z "$hookdir" ]]; then
    hookdir="$own"
    git config --global core.hooksPath "$hookdir"
    echo "note: set global core.hooksPath=$hookdir (now applies to ALL your repos; their own hooks still run)"
  fi
  hookdir="${hookdir/#\~/$HOME}"
  mkdir -p "$hookdir"
  local h f
  for h in post-merge post-checkout post-rewrite; do
    f="$hookdir/$h"
    if [[ ! -f "$f" ]]; then
      { printf '#!/usr/bin/env bash\n'; _hook_block; } > "$f"
      chmod +x "$f"; echo "created: $f"
    elif grep -qF "$WORMHOOK_HOOK_MARKER" "$f"; then
      echo "ok (already wired): $f"
    else
      { printf '\n'; _hook_block; } >> "$f"
      chmod +x "$f"; echo "appended wormhook block: $f"
    fi
  done
  # A hooks path the user already owned keeps its own semantics.
  [[ "$hookdir" == "$own" ]] || return 0
  for h in $WORMHOOK_CHAIN_HOOKS; do
    f="$hookdir/$h"
    if [[ ! -f "$f" ]]; then
      { printf '#!/usr/bin/env bash\n'; _chain_block; } > "$f"
    elif ! grep -qF "$WORMHOOK_CHAIN_MARKER" "$f"; then
      { printf '\n'; _chain_block; } >> "$f"
    fi
    chmod +x "$f"
  done
  echo "chained: each repository's own .git/hooks still run"
}
cmd_uninstall_git_hook() {
  local hookdir; hookdir="$(git config --global --get core.hooksPath 2>/dev/null || true)"
  [[ -z "$hookdir" ]] && { echo "no global core.hooksPath set"; return 0; }
  hookdir="${hookdir/#\~/$HOME}"
  local h f tmp
  for h in $WORMHOOK_CHAIN_HOOKS; do
    f="$hookdir/$h"
    { [[ -f "$f" ]] && grep -qF -e "$WORMHOOK_HOOK_MARKER" -e "$WORMHOOK_CHAIN_MARKER" "$f"; } || continue
    tmp="$f.wh.$$"
    awk -v o="$WORMHOOK_HOOK_MARKER" -v c="$WORMHOOK_HOOK_MARKER_END" \
      -v o2="$WORMHOOK_CHAIN_MARKER" -v c2="$WORMHOOK_CHAIN_MARKER_END" \
      '$0==o||$0==o2{s=1} !s{print} $0==c||$0==c2{s=0}' "$f" > "$tmp"
    if ! grep -qvE '^[[:space:]]*$|^#!' "$tmp"; then
      command rm -f "$f" "$tmp"; echo "removed (was wormhook-only): $f"
    else
      mv "$tmp" "$f"; chmod +x "$f"; echo "unwired: $f"
    fi
  done
  # Unset only the path this installer set, and only once nothing else lives there.
  if [[ "$hookdir" == "$(_own_hookdir)" ]] && rmdir "$hookdir" 2>/dev/null; then
    git config --global --unset core.hooksPath && echo "unset global core.hooksPath"
  fi
}

cmd_status() {
  echo "engine:   $ENGINE"
  echo "config:   $CONFIG $([[ -r "$CONFIG" ]] && echo '(present)' || echo '(missing — config --init)')"
  if [[ -r "$CONFIG" ]]; then
    BASES=(); _read_config_lines; TARGETS=()
    local b; for b in "${BASES[@]:-}"; do [[ -n "$b" ]] && _collect_targets "$b"; done
    echo "roots:    ${#BASES[@]} base(s) -> ${#TARGETS[@]} repo(s)"
  fi
  local b="$HOME/.local/bin/wormhook-scan"
  if [[ -L "$b" ]]; then
    echo "cli:      $b -> $(readlink "$b")  (legacy symlink — re-run install-cli)"
  elif [[ -x "$b" ]]; then
    echo "cli:      $b (launcher) -> $(cat "$PATHFILE" 2>/dev/null || echo '?')"
  else
    echo "cli:      not installed (install-cli)"
  fi
  if [[ "$(uname -s)" == "Darwin" ]]; then
    launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1 && echo "launchd:  loaded ($LABEL)" || echo "launchd:  not loaded (install-launchd)"
  fi
  local hookdir; hookdir="$(git config --global --get core.hooksPath 2>/dev/null || true)"; hookdir="${hookdir/#\~/$HOME}"
  if [[ -n "$hookdir" ]]; then
    local _n=0 _h
    for _h in post-merge post-checkout post-rewrite; do
      [[ -f "$hookdir/$_h" ]] && grep -qF "$WORMHOOK_HOOK_MARKER" "$hookdir/$_h" 2>/dev/null && _n=$((_n+1))
    done
    if [[ "$_n" == 3 ]]; then echo "git hook: installed in $hookdir (3/3 hooks)"
    elif [[ "$_n" -gt 0 ]]; then echo "git hook: PARTIAL ($_n/3 in $hookdir) — re-run install-git-hook"
    else echo "git hook: not installed (install-git-hook)"; fi
  else
    echo "git hook: not installed (install-git-hook)"
  fi
  # Whichever definition loads last wins; rc text shows the conflict, not which layer lost.
  local f rcs=() clobber
  for f in "$HOME/.zshrc" "$HOME/.zshenv" "$HOME/.bashrc" "$HOME/.bash_profile" "$HOME/.profile"; do
    [[ -f "$f" ]] && rcs+=("$f")
  done
  if [[ ${#rcs[@]} -gt 0 ]] && grep -qE 'wormhook-scan[[:space:]]+shell-init' "${rcs[@]}" 2>/dev/null; then
    clobber=$(grep -lE '^[[:space:]]*(npm|pnpm|yarn|bun|npx)[[:space:]]*\([[:space:]]*\)[[:space:]]*\{[^}]*sfw' "${rcs[@]}" 2>/dev/null)
    if [[ -n "$clobber" ]]; then
      echo "guard:    CONFLICT: a separate sfw wrapper in ${clobber//$'\n'/ } redefines npm/pnpm; compose them (/wormhook-setup)"
    else echo "guard:    shell-init loaded from rc"; fi
  fi
  [[ -f "$SWEEP_LOG" ]] && { echo "last sweep:"; tail -n 3 "$SWEEP_LOG" | sed 's/^/  /'; }
}
cmd_config() {
  case "${1:-}" in
    --show) if [[ -r "$CONFIG" ]]; then cat "$CONFIG"; else _die "no config at $CONFIG" 2; fi ;;
    --init|"")
      if [[ -e "$CONFIG" ]]; then echo "config exists: $CONFIG"; return 0; fi
      mkdir -p "$(dirname "$CONFIG")"
      if [[ -r "$SAMPLE" ]]; then cp "$SAMPLE" "$CONFIG"; else
        cat > "$CONFIG" <<'CONF'
# wormhook-scan roots — one path or glob per line; # comments allowed.
# Each teammate edits this for their own machine. Globs expand at scan time.
# ~/sandbox/git-repos/*/
# ~/sandbox/git-repos/*/*/
# ~/code/
CONF
      fi
      echo "wrote: $CONFIG  (edit it to point at where you keep your repos)" ;;
    *) _die "config: use --init or --show" 2 ;;
  esac
}
cmd_help() {
  cat <<TXT
wormhook-scan — run the wormhook supply-chain scanner outside Claude Code.

USAGE
  wormhook-scan [PATHS...] [--deps|--deep] [--persistence] [--literal] [--quarantine] [-q] [--notify] [--log F] [--json]
  wormhook-scan check [DIR] [-q] [--deps] [--quarantine]   # one-repo verdict; --deps adds node_modules
  wormhook-scan shell-init                # print opt-in npm/pnpm/yarn/bun/npx exec-guard
  wormhook-scan git-hook                  # used by installed git hooks (🟢 line without findings, loud banner on finding)
  wormhook-scan install-cli
  wormhook-scan install-launchd [--every SECONDS] [--no-load] [--quarantine] [--deps] [PATHS...]
  wormhook-scan install-git-hook
  wormhook-scan uninstall-launchd | uninstall-git-hook
  wormhook-scan status
  wormhook-scan config --init | --show

  Tip: in Claude Code, run /wormhook-setup for an interactive installer.
  Exec-guard (opt-in; refuses npm/pnpm/yarn/bun/npx on a dirty repo, outside Claude):
    eval "\$(wormhook-scan shell-init)"    # in ~/.zshrc/.bashrc, AFTER nvm/asdf

SCAN
  PATHS are repos, org dirs of repos, or any dir; each resolves to the git repo(s)
  at/under it (node_modules pruned). No PATHS -> \$WORMHOOK_SCAN_ROOTS or $CONFIG.
  (default)         persistence + source; no node_modules.
  --deps            add node_modules when its fingerprint changed or its cache expired.
  --deep            add node_modules and force the scan.
  --persistence     only the machine-wide (\$HOME) persistence checks.
  --literal         scan exactly the given dirs (skip git-repo discovery).
  --quarantine      opt-in containment (WORMHOOK_QUARANTINE=1): rename + chmod 000
                    EXACT-MATCH Tier-0 persistence artifacts (reversible; behavioral
                    matches stay report-only). Default: report-only.
  -q                silent when clean (for hooks / launchd).
  Exit: 0 clean · 1 critical (or machine persistence) · 2 degraded.
TXT
}


# Git output enters agent transcripts; cap the file list to limit context use.
CHANGED_MAX=20
cmd_git_hook() {
  local hook="${1:-}"; [ $# -gt 0 ] && shift   # $1=hook name; remaining "$@" are git's hook args
  local repo changed="" out glyph
  repo=$(git -C "$PWD" rev-parse --show-toplevel 2>/dev/null) || return 0
  # post-checkout supplies its range on argv; ORIG_HEAD belongs to merge/rebase.

  # Let git truncate the list so the total still includes omitted files.
  case "$hook" in
    post-checkout)
      [ "${3:-1}" = 1 ] && [ -n "${1:-}" ] && [ -n "${2:-}" ] && \
        changed=$(git -C "$repo" diff --stat=100 --stat-count="$CHANGED_MAX" "$1" "$2" 2>/dev/null) ;;
    *)
      git -C "$repo" rev-parse -q --verify ORIG_HEAD >/dev/null 2>&1 && \
        changed=$(git -C "$repo" diff --stat=100 --stat-count="$CHANGED_MAX" ORIG_HEAD HEAD 2>/dev/null) ;;
  esac
  out=$(_scan_one "$repo" nodeps); glyph=$(printf '%s' "$out" | _glyph)
  if [[ "$glyph" == "🚨" ]]; then
    printf '\033[1;31m⛔ wormhook: SUPPLY-CHAIN IOC after a git update — %s\033[0m\n' "${repo/#$HOME/~}"
    [[ -n "${changed:-}" ]] && printf '📋 this update changed:\n%s\n' "$changed"
    printf '%s\n' "$(printf '%s' "$out" | _detail)"
    printf '\033[1;31m⚠ Do NOT run npm/node/dev here until you have cleared that finding.\033[0m\n'
    return "$EXIT_CRIT"
  fi
  [[ "$glyph" == "🟡" ]] && printf '%s' "$out" | _systemmsg
  [[ "$glyph" == "🟢" ]] && printf '\033[0;32m🟢 wormhook: no known indicators in %s\033[0m\n' "${repo##*/}"
  return "$EXIT_OK"
}

cmd_check() {
  local dir="$PWD" mode=nodeps quiet=0 a
  for a in "$@"; do
    case "$a" in
      -q|--quiet-if-clean) quiet=1 ;;
      --deep) mode=deep ;;
      --fast) mode=nodeps ;;
      --deps) mode=fast ;;
      --quarantine) export WORMHOOK_QUARANTINE=1 ;;
      -*) _die "unknown check flag: $a" 2 ;;
      *) [[ -d "$a" ]] || _die "not a directory: $a" 2; dir="$a" ;;
    esac
  done
  _render_verdict "$(_scan_one "$dir" "$mode")" "$quiet"
}

# Do not wrap node: version managers invoke it frequently during setup.
cmd_shell_init() {
  cat <<'SH'
# wormhook exec-guard (eval "$(wormhook-scan shell-init)") — refuse npm/pnpm/yarn/bun/npx
# in a repo with a live supply-chain IOC. The out-of-Claude analog of the PreToolUse block.
# Load AFTER nvm/asdf. Not airtight (a direct ./node_modules/.bin/… or `command npm`
# bypasses it) — a tripwire, not a sandbox. Fail-open if wormhook-scan is absent.
#
# Name MUST stay DOUBLE-underscore. Claude Code snapshots the interactive shell into a
# file it sources in every Bash-tool call, and its generator filters out single-underscore
# functions (zsh's `_name` completion namespace). The unprefixed npm/pnpm/… wrappers below
# survive that filter; a single-underscore helper would NOT — leaving the wrappers calling
# an undefined function (`command not found`, then `&&` short-circuits so `command npm`
# never runs: npm bricks fail-CLOSED inside Claude). `__` dodges the filter, matching the
# __zoxide_*/__starship_* helpers that survive. Do not "tidy" it back to one underscore.
__wormhook_guard() {
  command -v wormhook-scan >/dev/null 2>&1 || return 0
  # Exit codes: 0 clean · 1 critical (IOC) · 2 degraded. Block ONLY on 1 — a degraded
  # scan (missing dep, timeout, unparseable verdict) must FAIL OPEN, not brick npm with
  # a false "IOC" message. The engine is fail-open by design; the guard must match.
  wormhook-scan check "$PWD" -q --deps; local rc=$?
  [ "$rc" -eq 1 ] || return 0
  printf '\033[1;31m⛔ wormhook blocked this command: supply-chain IOC in %s\n   run `wormhook-scan .` for detail; clear it before re-running.\033[0m\n' "$PWD" >&2
  return 1
}
npm()  { __wormhook_guard && command npm  "$@"; }
pnpm() { __wormhook_guard && command pnpm "$@"; }
yarn() { __wormhook_guard && command yarn "$@"; }
bun()  { __wormhook_guard && command bun  "$@"; }
npx()  { __wormhook_guard && command npx  "$@"; }
SH
}

case "${1:-}" in
  install-cli)         shift; cmd_install_cli "$@" ;;
  install-launchd)     shift; cmd_install_launchd "$@" ;;
  install-git-hook)    shift; cmd_install_git_hook "$@" ;;
  uninstall-launchd)   shift; cmd_uninstall_launchd "$@" ;;
  uninstall-git-hook)  shift; cmd_uninstall_git_hook "$@" ;;
  status)              shift; cmd_status "$@" ;;
  config)              shift; cmd_config "$@" ;;
  check)               shift; cmd_check "$@" ;;
  git-hook)            shift; cmd_git_hook "$@" ;;
  shell-init)          shift; cmd_shell_init "$@" ;;
  help|-h|--help)      cmd_help ;;
  scan)                shift; cmd_scan "$@" ;;
  *)                   cmd_scan "$@" ;;   # default verb: scan (PATHS/flags)
esac
