#!/usr/bin/env bash
# view_dashboard.sh — run a recon and open the dashboard with the freshest report.
#
# Usage:
#   ./view_dashboard.sh --domain example.com --all
#   ./view_dashboard.sh --domain example.com --wayback --fingerprint
#   ./view_dashboard.sh --ip 93.184.216.34 --internetdb
#   ./view_dashboard.sh --report ./recon_out/example/example.com_recon.json
#
# Defaults to opening the dashboard with the most recently produced *.json
# (either from this run or the newest in ./recon_out/).

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
DASHBOARD="$SCRIPT_DIR/osint_dashboard.html"

REPORT_PATH=""
OUT_DIR=""

run_recon() {
    if [[ -z "${OUT_DIR}" ]]; then
        OUT_DIR="$SCRIPT_DIR/recon_out/$(date +%Y%m%d_%H%M%S)"
    fi
    mkdir -p "$OUT_DIR"
    echo "[*] Running recon → $OUT_DIR"
    python3 "$SCRIPT_DIR/osint_recon.py" --output "$OUT_DIR" "$@"
    REPORT_PATH=$(ls -1t "$OUT_DIR"/*_recon.json 2>/dev/null | head -n1 || true)
}

open_dashboard() {
    local target="${1:-$REPORT_PATH}"
    if [[ -z "$target" || ! -f "$target" ]]; then
        echo "[!] No report to open. Drop a *_recon.json onto the dashboard instead."
        target=""
    fi
    echo "[+] Opening dashboard: $DASHBOARD"
    if command -v xdg-open >/dev/null 2>&1; then
        xdg-open "$DASHBOARD" >/dev/null 2>&1 || true
    elif command -v open >/dev/null 2>&1; then
        open "$DASHBOARD" >/dev/null 2>&1 || true
    else
        echo "    Open this URL in your browser: file://$DASHBOARD"
    fi
    if [[ -n "$target" ]]; then
        echo "[+] Report to drag onto the dashboard: $target"
    fi
}

case "${1:-}" in
    --report)
        REPORT_PATH="${2:?path to *_recon.json required}"
        open_dashboard "$REPORT_PATH"
        ;;
    "")
        echo "Usage:"
        echo "  $0 --domain <example.com> [other osint_recon.py flags]"
        echo "  $0 --ip <address> [other osint_recon.py flags]"
        echo "  $0 --report <path/to/_recon.json>"
        exit 1
        ;;
    *)
        if [[ "$1" == "--output" ]]; then
            OUT_DIR="${2:?output dir required}"
            shift 2
        fi
        run_recon "$@"
        open_dashboard
        ;;
esac
