<p align="center">
  <img src="docs/images/logo.png" width="176" alt="Emblema Godzilla do blooddec" />
</p>

<h1 align="center">blooddec</h1>

<p align="center">
  <strong>O descompilador nativo kaiju de 1 MiB — feito em Blood + C11 para agentes de IA e humanos que não querem esperar uma JVM subir.</strong>
</p>

<p align="center">
  <a href="README.md">English</a> · Ler em Português (BR)
</p>

---

## Por que o blooddec

A maioria dos workflows de engenharia reversa trava antes mesmo de imprimir a primeira função: uma distribuição Java de ~520 MiB, vários segundos de boot de JVM, centenas de megabytes de heap e scripts headless frágeis remendados depois.

O **blooddec** (`0.4.2`) substitui tudo isso por um único binário nativo de **`1.05 MiB`** compilado em **Blood (`v0.0.28`)** e **C11**:

- **Zero JVM, zero Docker, zero dependências pesadas** — cold start em **`1.84 ms`** e descompilação paralela de todas as **3.788 funções** da `libc.so.6` em **`74.35 ms`** (4 threads) com pico de **`15.02 MB`** de RAM.
- **Feito para agentes de IA desde o dia zero** — **paridade 100% CLI ↔ MCP** (`30` tools MCP autodescritivas com `outputSchema` e `annotations`, `4` resources, `3` resource templates, `4` prompts prontos e `27` comandos CLI), além da skill embarcada em [`skills/blooddec/SKILL.md`](skills/blooddec/SKILL.md).
- **Loop de agente abaixo de 1 ms** — **`0.08–0.48 ms/chamada`** via MCP stdio (`15–23×` mais rápido que chamar a CLI) e **`0.28–0.74 ms/chamada`** via MCP Streamable HTTP em loopback.
- **Multi-arquitetura e multi-formato** — `7` arquiteturas, `4` formatos de binário, recuperação automática de DWARF v2–v5, demangling Itanium C++ & RTTI/vtables, parser Windows PDB MSF v7.00, overlays JSON não-destrutivos, patch de bytes e cache SQLite.

---

## blooddec vs. Ghidra

<p align="center">
  <img src="docs/images/vs-ghidra-metrics.svg" alt="Comparativo de performance e consumo entre blooddec e Ghidra" width="100%" />
</p>

| Métrica | **blooddec `0.4.2`** | **Ghidra `12.2` (Headless)** |
| --- | --- | --- |
| **Tamanho do Binário / Pacote** | **`1.05 MiB`** binário nativo único (`1.100.232 B`) | `~520+ MiB` + runtime JDK 21 |
| **Cold Start (1 função)** | **`1.84 ms`** (`suite_O2`) · **`7.30 ms`** (`libc.so.6`) | `~3.000–8.000 ms` (JVM + init de projeto) |
| **Chamada Warm de Agente (MCP)** | **`0.080 ms/call`** (`suite_O2`) · **`0.479 ms/call`** (`libc`) | Requer bridge/plugin externo |
| **Batch Completo `libc.so.6` (3.788 funcs)** | **`74.35 ms`** mediana (4T, mín `68.85 ms`) | Dezenas de segundos a minutos |
| **Pico de Memória (RSS)** | **`3.00 MB`** (`ls`, 1T) · **`15.02 MB`** (`libc`, 4T) | `500 MB–2+ GB` de heap JVM |
| **Throughput Core (1 thread)** | **`~430k–480k funcs/s`** (`~2.1–2.3 µs/func`) | Não projetado para loops sub-ms |
| **Protocolo para Agentes de IA** | **MCP stdio + Streamable HTTP** nativos + **Skill** | Plugins de terceiros |
| **Dependências de Runtime** | Nenhuma (ELF nativo, `libsqlite3`, `zlib`) | JDK 21 + stack Gradle/GUI |

---

## Como Funciona

<p align="center">
  <img src="docs/images/architecture-flow.svg" alt="Pipeline de arquitetura do blooddec" width="100%" />
</p>

1. **Ingestão de Binários (`binary.blood`, `native/bd_ext.c`)** — Lê `ELF64`, `ELF32 (LE/BE)`, `PE32/PE32+` e `Mach-O 64` direto da memória; recupera automaticamente linhas/tipos DWARF v2–v5, RTTI/vtables Itanium C++ e símbolos Windows PDB MSF v7.00.
2. **Camada Segura em Blood (`*.blood`)** — Blood controla a CLI, serialização JSON, overlays não-destrutivos (`overlay.blood` com undo/redo), cache SQLite (`cache.blood`) e os dois servidores MCP (`mcp_server.blood`, `mcp_http.blood`).
3. **Motor C11 com Bump Arena (`native/`)** — Arena dedicada por função (`bd_arena.c`) faz lifting de código de máquina (`x86-64/32`, `AArch64`, `RV64IM` e ISAs compiladas via SLEIGH `ARM32`/`MIPS32`/`PPC32`) passando por SSA + otimizações (`bd_ssa.c`), estruturação de fluxo (`bd_struct.c`) e emissão de C limpo (`bd_emit.c`).
4. **Superfícies para Agentes e Humanos** — Mesmas capacidades na CLI (`--json`), MCP stdio e MCP Streamable HTTP (`127.0.0.1`), com códigos de saída determinísticos e contratos estritos.

---

## Agent-First: Paridade 100% MCP & CLI

Toda operação da CLI tem uma tool MCP tipada 1:1 — o agente nunca precisa adivinhar flags, fazer scraping de texto ou cair em gambiarra de shell.

| Canal | Comando | Latência (`libc.so.6` `atoi`) | Melhor Para |
| --- | --- | ---: | --- |
| **MCP stdio** | `blooddec mcp <bin> --overlay <ov.json>` | **`0.48 ms/call`** (`15–23×` mais rápido que CLI) | Sessões interativas de engenharia reversa com IA |
| **MCP Streamable HTTP** | `blooddec mcp-http <bin> --port 8765 --overlay <ov.json>` | **`0.74 ms/call`** (keep-alive + gzip) | Clientes MCP HTTP locais (`POST /mcp`) |
| **CLI** | `blooddec <cmd> ... --json` | `7.30 ms/call` (`1.84 ms` em binários pequenos) | Scripts de shell e consultas pontuais |

### Configuração `.mcp.json`

**MCP stdio (recomendado para agentes de código/RE):**
```json
{
  "mcpServers": {
    "blooddec": {
      "command": "/caminho/para/blooddec/build/blooddec",
      "args": ["mcp", "/caminho/para/alvo.bin", "--overlay", "/caminho/para/alvo.overlay.json"]
    }
  }
}
```

**MCP Streamable HTTP (apenas loopback):**
```bash
./build/blooddec mcp-http /caminho/para/alvo.bin --port 8765 --overlay /caminho/para/alvo.overlay.json
```
```json
{
  "mcpServers": {
    "blooddec": {
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

### Autodescoberta e Garantias de Contrato

- **`initialize.instructions`** retorna `serverInfo.version = "0.4.2"`, metadados do binário carregado, modo de persistência do overlay, fluxos canônicos e sintaxe de `define_struct`.
- **`tools/list` (30 tools)** declara `title`, `description` + `default` por campo, `outputSchema` e `annotations` MCP (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
- **`tools/call`** devolve JSON válido tanto em `content[0].text` quanto em `structuredContent`. Argumentos inválidos sempre retornam `isError: true`.
- **Resources & Prompts** expõem `4` resources estáticos `binary://*`, `3` templates parametrizados (`binary://function/{target}`, `binary://disasm/{target}`, `binary://xrefs/{target}`) e `4` prompts (`triage_binary`, `analyze_function`, `diff_and_audit`, `recover_types_and_export`).
- **Skill Embarcada e Contratos:** consulte [`skills/blooddec/SKILL.md`](skills/blooddec/SKILL.md) e [`skills/blooddec/references/contracts.md`](skills/blooddec/references/contracts.md).

---

## Alvos Suportados

| Categoria | Suporte |
| --- | --- |
| **Arquiteturas (7)** | `x86-64`, `x86-32` (`cdecl32`), `AArch64`, `RV64IM` (+ RVC básico), `MIPS32`, `PPC32`, `ARM32` |
| **Formatos de Binário (4)** | `ELF64`, `ELF32 (LE/BE)`, `PE32 / PE32+`, `Mach-O 64` |
| **Debug & Metadados** | DWARF v2–v5 (`.debug_line`, `.debug_info`), demangling Itanium C++ & RTTI/vtables, Windows PDB MSF v7.00 |
| **Fluxos de Engenharia Reversa** | Decompile, Disasm, IR raw/opt, CFG, Callgraph, Xrefs, Strings, Busca de Constantes, Diff de Binários, Overlays Não-Destrutivos (renames, assinaturas, structs, comentários, undo/redo), Patch de Bytes, Exportação de Projeto C Compilável, Batch Paralelo, Cache SQLite |

---

## Build e Verificação

Requisitos: Blood `v0.0.28` (`~/.local/blood/blood`), `clang` (ou `gcc`), `libsqlite3-dev`, `zlib1g-dev`, `python3`.

```bash
make check          # Checagem rápida de tipos/borrow do Blood
make test           # Testes unitários C11 (-Wall -Wextra -Werror) + testes Blood
make build          # Binário nativo otimizado -> build/blooddec (~1.05 MiB)
make roundtrip      # Descompila suite_O0 & suite_O2 -> recompila C -> valida saída exata
make mcp-verify     # Verifica as 30 tools MCP, 4 resources, 3 templates, 4 prompts, schemas e erros
make agent-verify   # Verifica exit codes CLI, erros JSON, --help por subcomando e MCP HTTP
make bench          # Benchmarks de latência, throughput, paralelismo e pico de RSS
```

### Exemplos Rápidos de CLI

```bash
# Triagem de binário
./build/blooddec info ./build/suite_O2 --json
./build/blooddec funcs ./build/suite_O2 --limit 20 --offset 0 --json
./build/blooddec find-constants ./build/suite_O2 0x7feb352d --width 4

# Descompilação, disassembly, IR bruto e CFG com linhas DWARF
./build/blooddec decompile ./build/suite_dbg_v5 hash_u32 --lines --json
./build/blooddec disasm ./build/suite_dbg_v5 hash_u32 --lines --json
./build/blooddec ir ./build/suite_O2 hash_u32 --raw --json
./build/blooddec cfg ./build/suite_O2 abs_i32 --json

# Overlay não-destrutivo (structs, assinaturas, renames e patch de bytes)
./build/blooddec annotate ./build/suite_O2 --overlay ov.json --struct Packet --fields "magic:uint32_t:0,len:uint32_t:4"
./build/blooddec annotate ./build/suite_O2 --overlay ov.json --addr 0x1290 --name murmur_mix32 --sig "uint32_t murmur_mix32(uint32_t x)"
./build/blooddec patch ./build/suite_O2 --overlay ov.json --addr 0x1290 --bytes "90 90" --out /tmp/patched_suite

# Diff, exportação de projeto C compilável, batch paralelo e cache SQLite
./build/blooddec diff ./build/suite_O0 ./build/suite_O2
./build/blooddec export-c ./build/suite_dbg_v5 --out /tmp/exported_c
./build/blooddec batch /lib/x86_64-linux-gnu/libc.so.6 --jobs 4 --json
./build/blooddec cache ./build/suite_O2 --cache /tmp/bd.db --warm
```

---

## Estrutura do Código

```text
blooddec/
├── main.blood                  # Entrypoint CLI (27 subcomandos, exit codes 0/1/2)
├── engine.blood                # Ponte FFI Blood <-> C11 e orquestração em batch
├── binary.blood                # Loader ELF/PE/Mach-O, tabela de símbolos e disassembly
├── overlay.blood               # Overlays JSON não-destrutivos (structs, renames, patches, undo)
├── cache.blood                 # Cache SQLite de descompilação
├── mcp_server.blood            # Servidor MCP stdio JSON-RPC (30 tools, resources, prompts)
├── mcp_http.blood              # Servidor MCP Streamable HTTP em loopback (keep-alive + gzip)
├── native/                     # Motor C11 em arena (decoders, SSA, structuring, emitter C, HTTP)
├── skills/blooddec/            # Skill embarcada para agentes + contratos das 30 tools/27 cmds
├── bench/                      # Testes de roundtrip, MCP, Agent-DX, Wave 5 e benchmarks
└── docs/images/                # Emblema Godzilla e banners SVG de arquitetura/métricas
```

Para detalhes internos de arquitetura e regras de contribuição, consulte [`ARCHITECTURE.md`](ARCHITECTURE.md) e [`AGENTS.md`](AGENTS.md).
