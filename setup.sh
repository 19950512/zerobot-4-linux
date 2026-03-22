#!/bin/bash
# =============================================================================
# ZeroBot + PaulistinhaOT no Linux via Wine — Setup (executa UMA VEZ)
# =============================================================================
# Edite as variáveis abaixo antes de rodar.
# Depois de configurar: bash setup.sh

set -e

# ── CONFIGURAÇÃO ──────────────────────────────────────────────────────────────
BOTTLES_DATA="$HOME/.var/app/com.usebottles.bottles/data/bottles"
RUNNER_NAME="caffe-9.7-x86_64"
ZEROBOT_BOTTLE="ZeroBot2"
ZEROLAUNCHER_DIR="$HOME/.var/app/com.usebottles.bottles/data/ZeroLauncher"
CLIENT_BIN="$HOME/.var/app/com.usebottles.bottles/data/bottles/bottles/PaulistinhaOT/drive_c/users/steamuser/AppData/Local/PaulistinhaOTlauncher/packages/Tibia/bin"
# ─────────────────────────────────────────────────────────────────────────────

RUNNER="$BOTTLES_DATA/runners/$RUNNER_NAME/bin"
WINEPREFIX="$BOTTLES_DATA/bottles/$ZEROBOT_BOTTLE"
OLE32_RUNNER="$BOTTLES_DATA/runners/$RUNNER_NAME/lib/wine/x86_64-windows/ole32.dll"
OLE32_SYS32="$WINEPREFIX/drive_c/windows/system32/ole32.dll"
WINRT_STUB="$WINEPREFIX/drive_c/windows/system32/windows.storage.accesscache.dll"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=== ZeroBot Linux Setup ==="
echo "Runner : $RUNNER"
echo "Prefix : $WINEPREFIX"
echo ""

# ── 1. Verificações ───────────────────────────────────────────────────────────
for d in "$RUNNER" "$WINEPREFIX" "$ZEROLAUNCHER_DIR" "$CLIENT_BIN"; do
    if [ ! -d "$d" ]; then
        echo "ERRO: diretório não encontrado: $d"
        echo "Verifique as variáveis no topo do script."
        exit 1
    fi
done

if [ ! -f "$RUNNER/wine64" ]; then
    echo "ERRO: wine64 não encontrado em $RUNNER"
    exit 1
fi

# ── 2. Stub WinRT: windows.storage.accesscache.dll ───────────────────────────
echo "[1/4] Criando stub WinRT..."
python3 "$SCRIPT_DIR/make_stub_dll.py" "$WINRT_STUB"
echo "      Instalado em: $WINRT_STUB"

# ── 3. Chave de registro WinRT ────────────────────────────────────────────────
echo "[2/4] Configurando registro WinRT..."
export WINEPREFIX
export PATH="$RUNNER:$PATH"
REG_KEY="HKLM\\Software\\Microsoft\\WindowsRuntime\\ActivatableClassId\\Windows.Storage.AccessCache.StorageApplicationPermissions"
"$RUNNER/wine64" reg add "$REG_KEY" /v ActivationType /t REG_DWORD /d 1 /f > /dev/null 2>&1
"$RUNNER/wine64" reg add "$REG_KEY" /v DllPath        /t REG_SZ    /d "windows.storage.accesscache.dll" /f > /dev/null 2>&1
"$RUNNER/wine64" reg add "$REG_KEY" /v Threading      /t REG_DWORD /d 1 /f > /dev/null 2>&1
"$RUNNER/wine64" reg add "$REG_KEY" /v TrustLevel     /t REG_DWORD /d 1 /f > /dev/null 2>&1
echo "      Registro configurado."

# ── 4. Patch ole32.dll (RevokeDragDrop use-after-free) ────────────────────────
echo "[3/4] Aplicando patch ole32.dll..."
python3 - "$OLE32_RUNNER" "$OLE32_SYS32" <<'PYEOF'
import sys, shutil, struct

runner_dll = sys.argv[1]
sys32_dll  = sys.argv[2]

# Patch: byte 0x293CE: 0x74 (jz +6) -> 0xEB (jmp +6)
# Skips IDropTarget_Release on already-freed object in RevokeDragDrop
# Pattern to find: confirms we are at the right location
PATCH_OFFSET = 0x293CE
ORIGINAL_BYTE = 0x74
PATCHED_BYTE  = 0xEB

with open(runner_dll, 'r+b') as f:
    f.seek(PATCH_OFFSET)
    current = struct.unpack('B', f.read(1))[0]
    if current == PATCHED_BYTE:
        print(f"      ole32 runner: já patchado (OK)")
    elif current == ORIGINAL_BYTE:
        f.seek(PATCH_OFFSET)
        f.write(bytes([PATCHED_BYTE]))
        print(f"      ole32 runner: patchado offset 0x{PATCH_OFFSET:X}: 0x{ORIGINAL_BYTE:02X} -> 0x{PATCHED_BYTE:02X}")
    else:
        print(f"      AVISO: byte em 0x{PATCH_OFFSET:X} é 0x{current:02X} (esperado 0x{ORIGINAL_BYTE:02X} ou 0x{PATCHED_BYTE:02X})")
        print(f"      Este patch pode não ser aplicável ao seu runner. Continuando...")

# Copiar para system32 (Wine precisa do arquivo lá para lookup)
shutil.copy2(runner_dll, sys32_dll)
print(f"      ole32 copiado para system32.")
PYEOF

# ── 5. Copiar deps ZeroBot para o diretório do cliente ────────────────────────
echo "[4/4] Copiando dependências ZeroBot para o cliente..."
DEPS_SRC="$ZEROLAUNCHER_DIR/deps_x64"
if [ ! -d "$DEPS_SRC" ]; then
    echo "      AVISO: $DEPS_SRC não encontrado. Pulando."
else
    for dll in abseil_dll.dll libcurl.dll libpng16.dll libprotobuf.dll libprotobuf-lite.dll lua51.dll zlib1.dll; do
        if [ -f "$DEPS_SRC/$dll" ]; then
            cp "$DEPS_SRC/$dll" "$CLIENT_BIN/$dll"
            echo "      Copiado: $dll"
        else
            echo "      AVISO: $dll não encontrado em deps_x64"
        fi
    done
fi

echo ""
echo "=== Setup concluído! ==="
echo "Agora execute: bash iniciar.sh"
