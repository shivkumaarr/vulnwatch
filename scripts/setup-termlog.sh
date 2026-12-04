#!/bin/sh
# Adds automatic per-terminal logging (via `script`) to your shell rc file so
# VulnWatch can watch every terminal you open. Idempotent.
set -eu
RC="${1:-$HOME/.zshrc}"
MARK="# >>> vulnwatch termlog >>>"
if grep -qF "$MARK" "$RC" 2>/dev/null; then
  echo "Already configured in $RC"; exit 0
fi
cat >> "$RC" << "BLOCK"
# >>> vulnwatch termlog >>>
if [[ $- == *i* && -z "$VW_LOGGING" ]]; then
  export VW_LOGGING=1
  mkdir -p "$HOME/termlogs"
  exec script -q -f "$HOME/termlogs/term_$(date +%Y%m%d_%H%M%S)_$$.log"
fi
# <<< vulnwatch termlog <<<
BLOCK
echo "Added to $RC. Open a new terminal, then run:  VW_LOGGING= vulnwatch -d ~/termlogs -o report.pdf"
