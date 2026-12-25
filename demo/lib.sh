# shellcheck shell=bash
# Shared helpers for the milestone demos (demo/mN.sh). See demo/README.md.
# Written for the bash 3.2 that ships with macOS: no associative arrays.

set -euo pipefail
# With pipefail, `cmd | grep -q` fails when grep stops reading before cmd
# has written everything (SIGPIPE), which happens once the output is larger
# than a pipe holds. Where the output can be large, use `grep … >/dev/null`.

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  B=$'\e[1m' D=$'\e[2m' G=$'\e[32m' R=$'\e[31m' C=$'\e[36m' Y=$'\e[33m' X=$'\e[0m'
else
  B='' D='' G='' R='' C='' Y='' X=''
fi

DEMO_PAUSE=${DEMO_PAUSE:-0}
_checks=() _results=() _step=0

# banner TITLE: the demo's title.
banner() {
  printf '\n%s══ %s ══%s\n' "$B" "$1" "$X"
}

# step TITLE: start a numbered step; pauses first when DEMO_PAUSE=1.
step() {
  if [[ "$DEMO_PAUSE" == 1 && $_step -gt 0 ]]; then
    read -r -p "${D}  ⏎ next step${X}" _ </dev/tty
  fi
  _step=$((_step + 1))
  printf '\n%s── %d. %s%s\n' "$C$B" "$_step" "$1" "$X"
}

# say TEXT...: narration, one paragraph.
say() {
  printf '%s\n' "$*" | fold -s -w 78 | sed 's/^/   /'
}

# note TEXT...: a highlighted aside.
note() {
  printf '   %s%s%s\n' "$Y" "$*" "$X"
}

# cmd TEXT: a command for the viewer to try; printed as is, never wrapped.
cmd() {
  printf '       %s%s%s\n' "$B" "$*" "$X"
}

# show CMD...: print the command, run it, indent its output dimmed. Returns
# the command's status.
show() {
  printf '   %s$ %s%s\n' "$B" "$*" "$X"
  local status=0
  "$@" 2>&1 | _dim || status=${PIPESTATUS[0]}
  return "$status"
}

_dim() {
  # Drop docker's progress chatter: container states and image build steps.
  grep -v -E '^ *(Container|Network|Volume|Image) |^#[0-9]+ |^$' |
    sed "s/^/     $D/; s/\$/$X/" || true
}

# check DESCRIPTION CMD...: run CMD silently and record whether it succeeded.
check() {
  local desc=$1
  shift
  if "$@" >/dev/null 2>&1; then
    printf '   %s✔ %s%s\n' "$G" "$desc" "$X"
    _results+=(pass)
  else
    printf '   %s✘ %s%s\n' "$R" "$desc" "$X"
    _results+=(FAIL)
  fi
  _checks+=("$desc")
}

# summary MILESTONE: print every check and exit non-zero if any failed.
summary() {
  local failed=0 i
  banner "$1: summary"
  for i in "${!_checks[@]}"; do
    if [[ "${_results[$i]}" == pass ]]; then
      printf '   %s✔%s %s\n' "$G" "$X" "${_checks[$i]}"
    else
      printf '   %s✘ %s%s\n' "$R" "${_checks[$i]}" "$X"
      failed=$((failed + 1))
    fi
  done
  echo
  if [[ $failed -eq 0 ]]; then
    printf '   %s%s: all %d checks passed.%s\n\n' "$G$B" "$1" "${#_checks[@]}" "$X"
  else
    printf '   %s%s: %d of %d checks FAILED.%s\n\n' "$R$B" "$1" "$failed" "${#_checks[@]}" "$X"
    exit 1
  fi
}
