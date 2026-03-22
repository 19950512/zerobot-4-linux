#!/bin/bash
# =============================================================================
# ZeroBot + PaulistinhaOT no Linux via Wine — Iniciar
# =============================================================================
# Edite as variáveis abaixo se necessário (mesmas do setup.sh).
# Uso: bash iniciar.sh

# ── CONFIGURAÇÃO ──────────────────────────────────────────────────────────────
BOTTLES_DATA="$HOME/.var/app/com.usebottles.bottles/data/bottles"
RUNNER_NAME="caffe-9.7-x86_64"
ZEROBOT_BOTTLE="ZeroBot2"
ZEROLAUNCHER_DIR="$HOME/.var/app/com.usebottles.bottles/data/ZeroLauncher"
CLIENT_EXE="$HOME/.var/app/com.usebottles.bottles/data/bottles/bottles/PaulistinhaOT/drive_c/users/steamuser/AppData/Local/PaulistinhaOTlauncher/packages/Tibia/bin/client.exe"
DISPLAY_NUM=":0"
# ─────────────────────────────────────────────────────────────────────────────

RUNNER="$BOTTLES_DATA/runners/$RUNNER_NAME/bin"
export WINEPREFIX="$BOTTLES_DATA/bottles/$ZEROBOT_BOTTLE"
export WINESERVER="$RUNNER/wineserver"
export DISPLAY="$DISPLAY_NUM"
export PATH="$RUNNER:$PATH"
export WINEDLLOVERRIDES="d3d11=b;dxgi=b"

# Matar wineserver anterior
"$WINESERVER" -k 2>/dev/null
sleep 1

# Iniciar PaulistinhaOT no mesmo WINEPREFIX (necessário para ZeroBot enxergar o processo)
cd "$(dirname "$CLIENT_EXE")"
"$RUNNER/wine64" "$CLIENT_EXE" &
cd - > /dev/null
sleep 2

# Iniciar ZeroBotLauncher
"$RUNNER/wine64" "$ZEROLAUNCHER_DIR/ZeroBotLauncher64.exe"
