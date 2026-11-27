#!/usr/bin/env bash
# BOLAScan installer: venv, deps, chromium, and skill symlink.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"

PY="${PYTHON:-python3.14}"
command -v "$PY" >/dev/null 2>&1 || PY="python3"
echo "[*] Using $("$PY" --version)"

if [ ! -d .venv ]; then
  "$PY" -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install -q --upgrade pip
python -m pip install -q -e ".[dev]"
echo "[*] Installing Chromium for the headless crawler..."
python -m playwright install chromium

# Symlink the skill into ~/.claude/skills so the agent can load it.
SKILL_SRC="$HERE/skill/bola-scanner"
SKILL_DST="${CLAUDE_SKILLS_DIR:-$HOME/.claude/skills}/bola-scanner"
mkdir -p "$(dirname "$SKILL_DST")"
if [ -L "$SKILL_DST" ] || [ -e "$SKILL_DST" ]; then rm -rf "$SKILL_DST"; fi
ln -s "$SKILL_SRC" "$SKILL_DST"
echo "[*] Skill linked: $SKILL_DST -> $SKILL_SRC"

echo
echo "[✓] Installed. Activate with: source $HERE/.venv/bin/activate"
echo "    Then: bacscan auth-check -c scan.yaml   (see skill/bola-scanner/references/scan.example.yaml)"
