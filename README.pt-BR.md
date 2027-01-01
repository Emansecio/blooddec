<p align="center">
  <img src="docs/images/logo.png" width="176" alt="Emblema Godzilla do blooddec" />
</p>

<h1 align="center">blooddec</h1>

<p align="center">
  <strong>O descompilador nativo kaiju de 1,2 MiB — feito em Blood + C11 para agentes de IA e humanos que não querem esperar JVM nem wrapper em Node.js.</strong>
</p>

<p align="center">
  <a href="README.md">English</a> · Ler em Português (BR)
</p>

---

## Por que o blooddec

A maioria das stacks de engenharia reversa ou arrasta uma JVM de ~520 MiB com vários segundos de boot (**Ghidra**) ou embrulha Ghidra/IDA/Hopper dentro de um orquestrador pesado em Node.js (**REA**).

O **blooddec** (`0.6.0`) coloca o descompilador nativo completo, extrator de containers, analisador estático de artefatos não-nativos e JS/Electron, matcher estrutural de funções, verificador de reconstrução C, tracer dinâmico `ptrace` read-only e servidor MCP dentro de um único binário nativo de **`~1.2 MiB`** compilado em **Blood (`v0.0.28`)** e **C11**:

- **Zero JVM, zero Node.js, zero Docker** — cold start em **`1.84 ms`**, descompila todas as **3.788 funções** da `libc.so.6` em **`74.35 ms`** (4 threads) com pico de **`15.02 MB`** de RAM.
- **Agent-first com paridade 100% CLI ↔ MCP** — **39** tools MCP autodescritivas (`outputSchema`, `annotations`, `initialize.instructions`), **budget de 32 KiB** com evidência retida e paginação por `evidence_id` (`inspect_view`), metadados explícitos de `limitations`, proteção anti-prompt-injection, **`blooddec setup` e `blooddec doctor` em 1 comando** e manifestos prontos para Claude Code, Cursor e Codex.
- **Loop de agente abaixo de 1 ms** — **`0.08–0.48 ms/chamada`** via MCP stdio (`15–23×` mais rápido que CLI) e **`0.28–0.74 ms/chamada`** via MCP Streamable HTTP em loopback.
- **Cobertura completa estática e dinâmica** — 7 ISAs nativas, 4 formatos nativos, DWARF v2–v5, RTTI/vtables Itanium C++, Windows PDB MSF v7.00, containers ZIP/APK/JAR/IPA/`ar` + Electron `.asar` + JS/Electron (`analyze_js`) + JVM `.class` + Android `.dex` (com hints JNI) + `.NET` CLR PE + Lua/LuaJIT + ROMs de console (`analyze_artifact`), `call_path` BFS, `match_functions` em duas passadas, `verify_reconstruction` e `trace_run` (`ptrace` read-only PIE-aware).

---

## blooddec vs. Ghidra vs. REA

<p align="center">
  <img src="docs/images/vs-ghidra-metrics.svg" alt="Comparativo de performance e consumo entre blooddec e Ghidra" width="100%" />
</p>

| Capacidade / Métrica | **blooddec `0.6.0`** | **Ghidra `12.2` (Headless)** | **REA (`morluto/rea`)** |
| --- | --- | --- | --- |
| **Descompilador Nativo Embutido** | **Sim** (motor arena Blood + C11) | Sim (Java + C++ SLEIGH) | **Não** (depende de Ghidra / IDA / Hopper / Binja) |
| **Tamanho da Distribuição** | **`~1.2 MiB`** binário nativo único | `~520+ MiB` + JDK 21 | Node.js 22–26 + npm + descompilador externo |
| **Cold Start (1 função)** | **`1.84 ms`** (`suite_O2`) · **`7.30 ms`** (`libc`) | `~3.000–8.000 ms` | Boot Node + cold start do provider |
| **Chamada Warm de Agente (MCP)** | **`0.080 ms`** (`suite_O2`) · **`0.479 ms`** (`libc`) | Requer bridge externa | Overhead de wrapper + latência do provider |
| **Batch `libc.so.6` (3.788 funcs)** | **`74.35 ms`** mediana (4T) | Dezenas de segundos a minutos | Depende do provider externo |
| **Pico de Memória (RSS)** | **`3.00 MB`** (`ls`, 1T) · **`15.02 MB`** (`libc`, 4T) | `500 MB–2+ GB` heap JVM | Heap Node + heap do provider |
| **Budget de Agente + Paginação** | **Nativo** (budget `32 KiB` + `inspect_view`) | Não | Nativo (`inspect_analysis_view`) |
| **Call-Path & Matching Stripped** | **Nativo** (`call_path`, `match_functions`) | Exige scripting | Nativo (delegado ao provider) |
| **Containers & Formatos Não-Nativos** | **Nativo em C11** (ZIP/APK/JAR/IPA/`ar`, ASAR, JS, JVM, DEX, .NET, Lua, ROMs) | Limitado | Nativo (Node.js) |
| **Trace Dinâmico Read-Only** | **Nativo Linux `ptrace`** (`~3 ms`, zero GDB/Frida) | Debugger externo | GDB / Frida / Rizin externos |
| **Setup em 1 Comando & Plugins** | **`blooddec setup` + `doctor`** + Claude/Cursor/Codex | Manual | `npx rea-agents setup` + plugins |

---

## Como Funciona

<p align="center">
  <img src="docs/images/architecture-flow.svg" alt="Pipeline de arquitetura do blooddec" width="100%" />
</p>

1. **Ingestão de Containers, Não-Nativos e Binários (`native/bd_study.c`, `native/bd_formats.c`, `binary.blood`, `native/bd_ext.c`)** — Abre arquivos ZIP/APK/JAR/IPA/`ar` e analisa JVM `.class`, Android `.dex`, `.NET` CLR PE, Electron `.asar`/JS, Lua/LuaJIT e ROMs de console via `mmap` zero-copy, lê `ELF64`, `ELF32 (LE/BE)`, `PE32/PE32+` e `Mach-O 64` direto da memória e recupera DWARF v2–v5, RTTI/vtables Itanium C++ e Windows PDB MSF v7.00.
2. **Camada Segura em Blood (`*.blood`)** — Blood coordena a CLI (`36` subcomandos + `help`), overlays não-destrutivos (`overlay.blood`), cache SQLite (`cache.blood`), paginação de evidência retida (`evidence.blood`), call-path/matching/setup (`study.blood`) e os dois servidores MCP (`mcp_server.blood`, `mcp_http.blood`).
3. **Motor C11 em Bump Arena (`native/`)** — Arena dedicada por função (`bd_arena.c`) faz lifting (`x86-64/32`, `AArch64`, `RV64IM` e SLEIGH `ARM32`/`MIPS32`/`PPC32`), SSA (`bd_ssa.c`), estruturação de fluxo (`bd_struct.c`) e emissão C limpa (`bd_emit.c`).
4. **Verificação e Observação (`native/bd_study.c`)** — Compila e testa C reconstruído (`verify_reconstruction`) e captura snapshots `ptrace` read-only de registradores/memória com suporte a PIE (`trace_run`), usando `PR_SET_NO_NEW_PRIVS` e timeout rígido.

---

## Estudos de Caso Educacionais

- **[Showcase 1: Reconstruir e Verificar um Hash `-O2` Stripped](docs/showcases/hash_reconstruction.md)** — `find-constants` → `decompile` → `verify` → `trace` (captura de registradores em `3 ms`).
- **[Showcase 2: Call-Path, Matching Stripped e Extração de APK/Archives](docs/showcases/call_path_and_matching.md)** — `call-path` BFS, `match-funcs` em duas passadas em `-O2 -s` e `inspect-container`.

---

## Agent-First: Paridade 100% MCP & CLI

| Canal | Comando | Latência (`libc.so.6` `atoi`) | Melhor Para |
| --- | --- | ---: | --- |
| **MCP stdio** | `blooddec mcp <bin> --overlay <ov.json>` | **`0.48 ms/call`** (`15–23×` mais rápido que CLI) | Sessões interativas de engenharia reversa com IA |
| **MCP Streamable HTTP** | `blooddec mcp-http <bin> --port 8765 --overlay <ov.json>` | **`0.74 ms/call`** (keep-alive + gzip) | Clientes MCP HTTP locais (`POST /mcp`) |
| **CLI** | `blooddec <cmd> ... --json` | `7.30 ms/call` (`1.84 ms` em binários pequenos) | Scripts de shell, setup e consultas pontuais |

### Setup em 1 Comando e Doctor

```bash
# Verificar compiladores, debugger e clientes MCP configurados
./build/blooddec doctor

# Simular registro sem alterar nenhum arquivo
./build/blooddec setup --client all --target /caminho/para/alvo.bin --dry-run

# Registrar com backup automático (.bak) no Claude Code, Cursor, Codex ou Antigravity
./build/blooddec setup --client claude --target /caminho/para/alvo.bin --overlay /caminho/para/alvo.overlay.json
```

Skill embarcada e contratos completos (39 tools MCP / 36 comandos CLI): [`skills/blooddec/SKILL.md`](skills/blooddec/SKILL.md) e [`skills/blooddec/references/contracts.md`](skills/blooddec/references/contracts.md).

---

## Alvos Suportados

| Categoria | Suporte |
| --- | --- |
| **Arquiteturas (7)** | `x86-64`, `x86-32` (`cdecl32`), `AArch64`, `RV64IM` (+ RVC básico), `MIPS32`, `PPC32`, `ARM32` |
| **Formatos de Binário (4)** | `ELF64`, `ELF32 (LE/BE)`, `PE32 / PE32+`, `Mach-O 64` |
| **Containers (Estático)** | `ZIP`, `APK`, `JAR`, `IPA`, `MSIX`, Unix `ar` (`.a`), Electron `.asar` com extração de membros |
| **Não-Nativos & Gerenciados** | JVM `.class`, Android `.dex` (com hints JNI), `.NET` CLR PE, JS/Electron (`analyze_js`), bytecode Lua/LuaJIT, ROMs de console (GB/GBA/NDS/N64/Mega Drive/PSX/Switch) |
| **Debug & Metadados** | DWARF v2–v5 (`.debug_line`, `.debug_info`), demangling Itanium C++ & RTTI/vtables, Windows PDB MSF v7.00 |
| **Estudo & Verificação** | Decompile, Disasm, IR raw/opt, CFG, Callgraph, Call-Path BFS, Xrefs, Strings, Busca de Constantes, Diff de Binários, Matching Estrutural Stripped, Overlays + Patching, Export Projeto C, Verify C Reconstruído, Trace `ptrace` Read-Only, Batch Paralelo, Cache SQLite |

---

## Build e Verificação

Requisitos: Blood `v0.0.28` (`~/.local/blood/blood`), `clang` (ou `gcc`), `libsqlite3-dev`, `zlib1g-dev`, `python3`. `Makefile` auto-paralelo (`-j$(nproc)`, `-pipe`, `--offline`, alvos incrementais).

```bash
make check          # Checagem rápida de tipos/borrow do Blood
make test           # Testes unitários C11 (-Wall -Wextra -Werror) + testes Blood
make build          # Binário nativo otimizado -> build/blooddec (~1.22 MiB; ~1,5s clean warm, 14 ms no-op)
make roundtrip      # Descompila suite_O0 & suite_O2 -> recompila C -> valida saída exata
make mcp-verify     # Verifica as 39 tools MCP, 4 resources, 3 templates, 4 prompts, budget e erros
make agent-verify   # Verifica exit codes CLI, erros JSON, --help, Waves 1-8 e MCP HTTP
make bench          # Benchmarks de latência, throughput, paralelismo e pico de RSS
```

---

## Estrutura do Código

```text
blooddec/
├── main.blood                  # Entrypoint CLI (36 subcomandos + help, exit codes 0/1/2)
├── engine.blood                # Ponte FFI Blood <-> C11 e orquestração em batch
├── binary.blood                # Loader ELF/PE/Mach-O, tabela de símbolos e disassembly
├── overlay.blood               # Overlays JSON não-destrutivos (structs, renames, patches, undo)
├── cache.blood                 # Cache SQLite de descompilação
├── evidence.blood              # Budget 32 KiB, paginação de evidência retida e limitations
├── study.blood                 # doctor, setup, call-path BFS, match-funcs, container, formats, verify, trace
├── mcp_server.blood            # Servidor MCP stdio JSON-RPC (39 tools, resources, prompts)
├── mcp_http.blood              # Servidor MCP Streamable HTTP em loopback (keep-alive + gzip)
├── native/                     # Motor C11 em arena (decoders, SSA, structuring, C emitter, HTTP, study/ptrace, formats)
├── skills/blooddec/            # Skill embarcada para agentes + contratos das 39 tools/36 cmds
├── .claude-plugin/             # Manifesto de plugin Claude Code
├── .cursor-plugin/             # Manifesto de plugin Cursor
├── .codex-plugin/              # Manifesto de plugin Codex
├── bench/                      # Testes de roundtrip, MCP, Agent-DX e benchmarks
└── docs/                       # Emblema Godzilla, banners SVG e showcases educacionais
```

Para detalhes internos de arquitetura e regras de contribuição, consulte [`ARCHITECTURE.md`](ARCHITECTURE.md) e [`AGENTS.md`](AGENTS.md).
