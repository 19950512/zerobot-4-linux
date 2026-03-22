# ZeroBot + PaulistinhaOT no Linux via Wine

Configuração completa para rodar o ZeroBotLauncher64.exe injetando no PaulistinhaOT (cliente Tibia) no Linux via Wine com Bottles.

<img src="image.png">


---

## Requisitos

- Linux 64-bit (testado no Ubuntu 22.04+)
- [Bottles](https://usebottles.com/) instalado via Flatpak
- Runner **caffe-9.7-x86_64** instalado no Bottles *(ver instruções abaixo)*
- ZeroBot instalado no Bottles (bottle chamado `ZeroBot2`)
- PaulistinhaOT instalado no Bottles (bottle chamado `PaulistinhaOT`)
- Python 3 (`python3` disponível no terminal)

---

## Passo a passo completo

### 1. Instalar o runner caffe-9.7-x86_64 no Bottles

1. Abra o Bottles
2. Vá em **Preferences → Runners**
3. Baixe o runner **caffe-9.7** (ou versão mais recente caffe)

O runner ficará em:
```
~/.var/app/com.usebottles.bottles/data/bottles/runners/caffe-9.7-x86_64/
```

### 2. Criar o bottle ZeroBot2

1. No Bottles, crie um novo bottle chamado **ZeroBot2**
2. Selecione o runner **caffe-9.7-x86_64**
3. Tipo: **Application**
4. Copie o `ZeroBotLauncher64.exe` e a pasta `ZeroLauncher` completa para:
   ```
   ~/.var/app/com.usebottles.bottles/data/ZeroLauncher/
   ```
   Essa pasta deve ter a seguinte estrutura:
   ```
   ZeroLauncher/
   ├── ZeroBotLauncher64.exe
   ├── ZeroBotLauncher.exe
   ├── ZeroBot.exe
   ├── deps/          ← DLLs 32-bit
   ├── deps_x64/      ← DLLs 64-bit (abseil, libcurl, lua51, etc.)
   └── data/
       ├── ZeroBot-6.8.3.0.dll  ← (ou a versão do seu cliente)
       └── ...
   ```

### 3. Instalar o PaulistinhaOT

1. No Bottles, crie um bottle chamado **PaulistinhaOT**
2. Instale o PaulistinhaOT normalmente por ele
3. O cliente deve ficar em:
   ```
   ~/.var/app/com.usebottles.bottles/data/bottles/bottles/PaulistinhaOT/
     drive_c/users/steamuser/AppData/Local/PaulistinhaOTlauncher/packages/Tibia/bin/client.exe
   ```

### 4. Configurar os scripts

Edite as variáveis no topo de `setup.sh` e `iniciar.sh` se os seus caminhos forem diferentes dos padrão:

```bash
BOTTLES_DATA="$HOME/.var/app/com.usebottles.bottles/data/bottles"
RUNNER_NAME="caffe-9.7-x86_64"
ZEROBOT_BOTTLE="ZeroBot2"
ZEROLAUNCHER_DIR="$HOME/.var/app/com.usebottles.bottles/data/ZeroLauncher"
CLIENT_BIN="...PaulistinhaOT.../Tibia/bin"
DISPLAY_NUM=":0"   ← use :0 se quiser abrir na sua tela atual
```

> **Sobre DISPLAY:**
> - Use `DISPLAY=:0` para abrir na sua tela normal (padrão para desktops)
> - Use `DISPLAY=:1` se estiver usando Xvfb (display virtual headless)
> - Para criar um display virtual: `Xvfb :1 -screen 0 1024x768x24 &`

### 5. Executar o setup (apenas uma vez)

```bash
bash setup.sh
```

### 6. Iniciar

```bash
bash iniciar.sh
```

No ZeroBotLauncher que abrir, selecione o processo **client.exe** e injete.

---

## O que o setup faz (detalhes técnicos)

### Fix 1 — Stub WinRT `StorageApplicationPermissions`

**Problema:** ZeroBotLauncher64.exe é uma app Tauri/WebView2 que chama a API WinRT `Windows.Storage.AccessCache.StorageApplicationPermissions`. O Wine não tem essa implementação — o app trava ao iniciar.

**Solução:** `make_stub_dll.py` constrói um PE32+ stub DLL que implementa `IActivationFactory` e `IStorageApplicationPermissionsStatics` como no-ops. O setup instala em `system32` e cria a chave de registro WinRT necessária.

### Fix 2 — Crash `ole32.dll` (RevokeDragDrop use-after-free)

**Problema:** O WebView2 libera o objeto `IDropTarget` antes de chamar `RevokeDragDrop`. O Wine tenta dar `Release()` num ponteiro já liberado → page fault / crash.

**Solução:** Patch de 1 byte no `ole32.dll` do runner:
- Arquivo: `runners/caffe-9.7-x86_64/lib/wine/x86_64-windows/ole32.dll`
- Offset `0x293CE`: `0x74` (jz) → `0xEB` (jmp) — pula o Release

> ⚠️ **Este patch é específico para o runner caffe-9.7-x86_64.** O script verifica o byte antes de aplicar e avisa se o offset não corresponder. Em outros runners ou versões, o offset pode ser diferente.

> **Por que patchamos o runner e não o system32?**
> O Wine carrega DLLs builtin diretamente do diretório do runner (`lib/wine/x86_64-windows/`). A cópia em `system32` existe apenas como entrada no filesystem virtual do Windows — o código real vem do runner.

### Fix 3 — PaulistinhaOT invisível na lista do ZeroBot

**Problema:** O ZeroBot enumera processos via wineserver do Wine. Processos em bottles (WINEPREFIXes) diferentes têm wineservers diferentes e não se enxergam.

**Solução:** `iniciar.sh` inicia o `client.exe` usando o `WINEPREFIX` do bottle `ZeroBot2`, mesmo prefix do ZeroBotLauncher. O executável pode estar fisicamente em qualquer pasta — o que importa é qual wineserver gerencia o processo.

### Fix 4 — "Corrupted or missing deps"

**Problema:** Ao injetar `ZeroBot-6.8.3.0.dll` no `client.exe`, o loader busca DLLs de dependência no diretório do executável. Elas estavam apenas em `ZeroLauncher/deps_x64/`.

**Solução:** O setup copia `deps_x64/*.dll` para o diretório do `client.exe`.

> O cliente PaulistinhaOT usa Qt **6.8.3**, por isso o ZeroBot usa `ZeroBot-6.8.3.0.dll`. Se o seu cliente for uma versão diferente de Qt, a DLL correspondente deve existir em `ZeroLauncher/data/`.

---

## Troubleshooting

**"diretório não encontrado" no setup.sh**
→ Edite as variáveis no topo do script com os caminhos corretos da sua instalação.

**Janela não abre / tela preta**
→ Verifique o valor de `DISPLAY_NUM` em `iniciar.sh`. Use `:0` para o display padrão do desktop.

**"AVISO: byte em 0x293CE é 0xXX" no setup**
→ O patch do ole32 não é aplicável ao seu runner. O ZeroBotLauncher pode travar ao fechar. Procure pela sequência `74 06 8B 00 FF 50` no ole32.dll do seu runner para encontrar o offset correto.

**client.exe não aparece na lista do ZeroBot**
→ Confirme que ambos foram iniciados pelo mesmo `iniciar.sh` (mesmo WINEPREFIX). Reinicie tudo com `bash iniciar.sh`.

**"Corrupted or missing deps" ainda aparece**
→ Rode `bash setup.sh` novamente para garantir que as deps foram copiadas. Verifique se `deps_x64/` existe em `ZEROLAUNCHER_DIR`.
