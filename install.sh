#!/usr/bin/env bash
set -euo pipefail

# Install riven-security-audit AI skill for Antigravity, Claude Code, Gemini CLI,
# Codex, Cursor, Windsurf, GitHub Copilot, OpenCode, or ALL agents at once.
# Usage:
#   ./install.sh --global [all|antigravity|claude|gemini|codex|cursor|windsurf|opencode]
#   ./install.sh /path/to/your-repo [all|antigravity|claude|gemini|codex|cursor|windsurf|copilot|opencode]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$SCRIPT_DIR/.agents/skills/riven-security-audit"

if [[ ! -d "$SOURCE_DIR" ]]; then
  echo "Error: skill source not found at $SOURCE_DIR" >&2
  exit 1
fi

TARGET="${1:-}"
AGENT="${2:-all}"

if [[ -z "$TARGET" ]]; then
  echo "Usage: $0 <target-repo-path|--global> [all|antigravity|claude|gemini|codex|cursor|windsurf|copilot|opencode]" >&2
  exit 1
fi

install_to() {
  local dest_base="$1"
  local dest_dir="$dest_base/riven-security-audit"
  mkdir -p "$dest_base"
  rm -rf "$dest_dir"
  cp -R "$SOURCE_DIR" "$dest_dir"
  echo "  [installed] $dest_dir"
}

echo "Installing riven-security-audit ($AGENT)..."

if [[ "$TARGET" == "--global" ]]; then
  case "$AGENT" in
    all)
      install_to "$HOME/.gemini/config/skills"
      install_to "$HOME/.gemini/skills"
      install_to "$HOME/.claude/skills"
      install_to "$HOME/.codex/skills"
      install_to "$HOME/.cursor/skills"
      install_to "$HOME/.codeium/windsurf/skills"
      install_to "$HOME/.config/opencode/skills"
      ;;
    antigravity) install_to "$HOME/.gemini/config/skills" ;;
    gemini)      install_to "$HOME/.gemini/skills" ;;
    claude)      install_to "$HOME/.claude/skills" ;;
    codex)       install_to "$HOME/.codex/skills" ;;
    cursor)      install_to "$HOME/.cursor/skills" ;;
    windsurf)    install_to "$HOME/.codeium/windsurf/skills" ;;
    opencode)    install_to "$HOME/.config/opencode/skills" ;;
    copilot)     echo "Error: GitHub Copilot skills are repository-scoped (.github/skills)." >&2; exit 1 ;;
    *)           echo "Unknown agent: $AGENT" >&2; exit 1 ;;
  esac
else
  REPO_ROOT="$(cd "$TARGET" && pwd)"
  case "$AGENT" in
    all)
      install_to "$REPO_ROOT/.agents/skills"
      install_to "$REPO_ROOT/.claude/skills"
      install_to "$REPO_ROOT/.gemini/skills"
      install_to "$REPO_ROOT/.cursor/skills"
      install_to "$REPO_ROOT/.windsurf/skills"
      install_to "$REPO_ROOT/.github/skills"
      ;;
    antigravity|codex|opencode) install_to "$REPO_ROOT/.agents/skills" ;;
    claude)                     install_to "$REPO_ROOT/.claude/skills" ;;
    gemini)                     install_to "$REPO_ROOT/.gemini/skills" ;;
    cursor)                     install_to "$REPO_ROOT/.cursor/skills" ;;
    windsurf)                   install_to "$REPO_ROOT/.windsurf/skills" ;;
    copilot)                    install_to "$REPO_ROOT/.github/skills" ;;
    *)                          echo "Unknown agent: $AGENT" >&2; exit 1 ;;
  esac
fi

echo "Done."
