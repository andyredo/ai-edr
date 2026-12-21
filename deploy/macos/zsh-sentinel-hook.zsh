# Sentinel interactive shell hook (standard mode, macOS).
#
# Logs every interactive command line to the unified log, where the Sentinel daemon picks it up
# (`log stream` predicate: process == "logger" AND eventMessage CONTAINS "sentinel-shell").
# Cheap (one logger fork per command), no secrets scrubbing: do not install where users type
# passwords on the command line unless that is acceptable under your policy.
#
# Install system-wide (as root): append this file to /etc/zshrc once, e.g.
#   grep -q SENTINEL_SHELL_HOOK /etc/zshrc || cat zsh-sentinel-hook.zsh >> /etc/zshrc
# Via MDM: a script payload running the same command. macOS updates may reset /etc/zshrc: re-run on a schedule.
#
# Limits: only zsh (the macOS default); bash and fish are not covered; users can unset the hook;
# commands run by non-interactive shells and GUI apps are covered by process telemetry, not this.

if [[ -o interactive && -z "${SENTINEL_SHELL_HOOK:-}" ]]; then
  typeset -g SENTINEL_SHELL_HOOK=1
  autoload -Uz add-zsh-hook 2>/dev/null
  _sentinel_preexec() {
    # $1 is the command line as typed. Newlines are flattened so that one command is one log line.
    local c="${1//$'\n'/ ; }"
    /usr/bin/logger -p user.notice -t sentinel-shell "sentinel-shell: uid=$UID pid=$$ cwd=$PWD cmd=${c:0:2000}" 2>/dev/null
  }
  add-zsh-hook preexec _sentinel_preexec 2>/dev/null
fi
