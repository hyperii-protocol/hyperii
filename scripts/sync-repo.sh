#!/usr/bin/env bash
# =============================================================================
# HyperII v3.0 -- Cross-Laptop Dual-Remote Sync Helper (GitLab origin + GitHub)
# Usage:
#   ./scripts/sync-repo.sh status
#   ./scripts/sync-repo.sh pull
#   ./scripts/sync-repo.sh push
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

ACTION="${1:-status}"

show_state() {
    echo "================================================================================"
    echo "  HyperII v3.0 -- Dual-Remote Sync Status (Linux / Ubuntu)"
    echo "  Workspace : $REPO_ROOT"
    echo "================================================================================"

    git fetch origin --prune
    git fetch github --prune

    BRANCH="$(git rev-parse --abbrev-ref HEAD)"
    LOCAL_SHA="$(git rev-parse HEAD)"
    ORIGIN_SHA="$(git rev-parse origin/main)"
    GITHUB_SHA="$(git rev-parse github/main)"

    echo "  Branch         : $BRANCH"
    echo "  Local HEAD     : $LOCAL_SHA"
    echo "  origin/main    : $ORIGIN_SHA  (ahead behind: $(git rev-list --left-right --count HEAD...origin/main))"
    echo "  github/main    : $GITHUB_SHA  (ahead behind: $(git rev-list --left-right --count HEAD...github/main))"

    if [ "$ORIGIN_SHA" != "$GITHUB_SHA" ]; then
        echo "  [WARN] origin/main and github/main differ!"
    fi

    echo "--- Working Tree (short) ---"
    git status --short || true
    echo "================================================================================"
}

has_tracked_changes() {
    ! git diff --quiet || ! git diff --cached --quiet
}

case "$ACTION" in
    status)
        show_state
        ;;
    pull)
        show_state
        if has_tracked_changes; then
            echo "[ERROR] Refusing pull: tracked modified or staged changes exist. Commit or stash first."
            exit 1
        fi
        ORIGIN_SHA="$(git rev-parse origin/main)"
        GITHUB_SHA="$(git rev-parse github/main)"
        if [ "$ORIGIN_SHA" != "$GITHUB_SHA" ]; then
            echo "[ERROR] Refusing automatic pull: origin/main and github/main are not at the same commit."
            echo "        Inspect 'git log --oneline --left-right origin/main...github/main' and reconcile explicitly."
            exit 1
        fi
        git pull --ff-only origin main
        echo "[OK] Local main fast-forwarded to $ORIGIN_SHA (synced with both origin and github)."
        ;;
    push)
        show_state
        if has_tracked_changes; then
            echo "[ERROR] Refusing push: tracked uncommitted or staged changes remain."
            echo "        Selectively stage ('git add -- <files>') and commit first. Never use 'git add -A'."
            exit 1
        fi
        git push origin main
        git push github main
        echo "[OK] Pushed main to both origin (GitLab) and github (GitHub)."
        ;;
    *)
        echo "Usage: $0 [status|pull|push]"
        exit 2
        ;;
esac
