#!/usr/bin/env bash
# ==============================================================================
# Kitsune — Hybrid Reverse Engineering Workbench (Linux Installer)
# Supporta: Fedora/RHEL (dnf), Debian/Ubuntu/Mint (apt), Arch/Manjaro (pacman),
#           openSUSE (zypper). Zero dipendenze pip!
#
# Uso:
#   ./install.sh                  # Installa dipendenze base + launcher 'kitsune' + icona desktop
#   ./install.sh --with-wine      # Include anche Wine/winedbg per debug live Windows PE (.exe)
#   ./install.sh --check-only     # Verifica dipendenze e tool presenti senza installare nulla
#   ./install.sh --uninstall      # Rimuove launcher ~/.local/bin/kitsune e voce desktop
# ==============================================================================
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_LINK="${HOME}/.local/bin/kitsune"
DESKTOP_FILE="${HOME}/.local/share/applications/kitsune.desktop"

WITH_WINE=0
CHECK_ONLY=0
UNINSTALL=0

for arg in "$@"; do
    case "$arg" in
        --with-wine) WITH_WINE=1 ;;
        --check-only) CHECK_ONLY=1 ;;
        --uninstall) UNINSTALL=1 ;;
        -h|--help)
            sed -n '2,12p' "$0"
            exit 0
            ;;
        *)
            echo "[ERRORE] Opzione sconosciuta: $arg (usa --help)"
            exit 1
            ;;
    esac
done

if [[ "$UNINSTALL" -eq 1 ]]; then
    echo "=== Rimozione launcher Kitsune ==="
    rm -f "$BIN_LINK" "$DESKTOP_FILE"
    echo "[OK] Rimossi $BIN_LINK e $DESKTOP_FILE."
    exit 0
fi

echo "============================================================"
echo "  🦊 Kitsune — Hybrid Reverse Engineering Workbench Installer"
echo "============================================================"
echo "Cartella progetto: $APP_DIR"
echo

check_cmd() {
    local name="$1"
    if command -v "$name" >/dev/null 2>&1; then
        printf "  [OK]   %-14s -> %s\n" "$name" "$(command -v "$name")"
        return 0
    else
        printf "  [MISS] %-14s -> non trovato\n" "$name"
        return 1
    fi
}

echo "--- Verifica prerequisiti di sistema ---"
MISSING=0
check_cmd python3 || MISSING=1
check_cmd gdb     || MISSING=1
check_cmd objdump || MISSING=1
check_cmd readelf || MISSING=1
check_cmd gcc     || true

if python3 -c "import tkinter" >/dev/null 2>&1; then
    printf "  [OK]   %-14s -> disponibile\n" "python3-tk"
else
    printf "  [MISS] %-14s -> non trovato\n" "python3-tk"
    MISSING=1
fi

echo
echo "--- Verifica tool opzionali (Ghidra / Wine / Proton) ---"
if command -v winedbg >/dev/null 2>&1; then
    printf "  [OK]   %-14s -> %s\n" "winedbg" "$(command -v winedbg)"
else
    printf "  [OPT]  %-14s -> non installato (usa --with-wine per debug live .exe)\n" "winedbg"
fi

GHIDRA_FOUND="$(python3 -c "import sys; sys.path.insert(0, '$APP_DIR'); from ghidra_backend import GhidraDecompiler; print(GhidraDecompiler.find_analyze_headless() or '')" 2>/dev/null || true)"
if [[ -n "$GHIDRA_FOUND" ]]; then
    printf "  [OK]   %-14s -> %s\n" "Ghidra" "$GHIDRA_FOUND"
else
    printf "  [OPT]  %-14s -> non rilevato (configurabile da Impostazioni)\n" "Ghidra"
fi

if [[ "$CHECK_ONLY" -eq 1 ]]; then
    echo
    echo "[CHECK-ONLY] Nessuna modifica applicata al sistema."
    exit 0
fi

install_packages() {
    if command -v dnf >/dev/null 2>&1; then
        echo "[DNF] Rilevata distribuzione Fedora / RHEL..."
        local pkgs=(python3 python3-tkinter binutils gdb gcc)
        [[ "$WITH_WINE" -eq 1 ]] && pkgs+=(wine)
        sudo dnf install -y "${pkgs[@]}"
    elif command -v apt-get >/dev/null 2>&1; then
        echo "[APT] Rilevata distribuzione Debian / Ubuntu / Mint..."
        local pkgs=(python3 python3-tk binutils gdb gcc)
        [[ "$WITH_WINE" -eq 1 ]] && pkgs+=(wine64 wine)
        sudo apt-get update
        sudo apt-get install -y "${pkgs[@]}"
    elif command -v pacman >/dev/null 2>&1; then
        echo "[PACMAN] Rilevata distribuzione Arch / Manjaro..."
        local pkgs=(python tk binutils gdb gcc)
        [[ "$WITH_WINE" -eq 1 ]] && pkgs+=(wine)
        sudo pacman -S --needed --noconfirm "${pkgs[@]}"
    elif command -v zypper >/dev/null 2>&1; then
        echo "[ZYPPER] Rilevata distribuzione openSUSE..."
        local pkgs=(python3 python3-tk binutils gdb gcc)
        [[ "$WITH_WINE" -eq 1 ]] && pkgs+=(wine)
        sudo zypper --non-interactive install "${pkgs[@]}"
    else
        echo "[ATTENZIONE] Package manager non riconosciuto. Installa manualmente: python3, tkinter, gdb, binutils, gcc."
    fi
}

if [[ "$MISSING" -eq 1 || "$WITH_WINE" -eq 1 ]]; then
    echo
    echo "--- Installazione pacchetti di sistema ---"
    install_packages
fi

echo
echo "--- Creazione comando CLI 'kitsune' e voce Desktop ---"
mkdir -p "${HOME}/.local/bin" "${HOME}/.local/share/applications"

cat > "$BIN_LINK" <<EOF
#!/usr/bin/env bash
exec python3 "${APP_DIR}/main.py" "\$@"
EOF
chmod +x "$BIN_LINK"

cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=Kitsune RE Workbench
Comment=Hybrid Static (ELF/PE) & Dynamic (GDB/Wine/Ghidra) Reverse Engineering IDE
Exec=${BIN_LINK} %f
Path=${APP_DIR}
Terminal=false
Categories=Development;Debugger;Security;
StartupNotify=true
EOF

echo "[OK] Launcher CLI creato in: $BIN_LINK"
echo "[OK] Voce menu Desktop creata in: $DESKTOP_FILE"
echo
echo "Avvia Kitsune con:  kitsune"
echo "Oppure:             python3 ${APP_DIR}/main.py"
