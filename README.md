# Find Evil — Self-Correcting DFIR Triage Agent

> Typed MCP boundary + self-correction loop = structural hallucination prevention for incident response.

Built for the [Find Evil Hackathon](https://findevil.devpost.com/) (SANS Institute, 2026).

## Architecture

```
OpenClaw Agent (self-correcting triage loop)
    │ MCP Protocol (typed, no shell escape)
    ▼
Purpose-Built MCP Server (10 forensic tools)
    │ docker exec (fixed commands only)
    ▼
SIFT Workstation Container (read-only evidence)
```

## Key Design Decisions

1. **No `execute_shell_cmd`** — The MCP server exposes only typed forensic tools. The agent physically cannot run arbitrary commands.
2. **Self-correction loop** — Every finding is self-evaluated for timeline consistency, corroboration (2+ sources), and hallucination markers. Max 3 iterations.
3. **Audit trail** — Every tool call, reasoning step, and correction is logged as structured JSON.
4. **Confidence scoring** — HIGH (2+ artifact sources), MEDIUM (1 source), LOW (inference only).

## MCP Tools

| Tool | Artifact | Purpose |
|------|----------|---------|
| `get_amcache` | Amcache.hve | Program execution evidence |
| `extract_mft_timeline` | $MFT | Filesystem timeline |
| `analyze_prefetch` | Prefetch/*.pf | Execution history |
| `parse_evtx_logs` | *.evtx | Windows event logs |
| `extract_registry_keys` | Registry hives | Persistence, services |
| `parse_shimcache` | SYSTEM hive | Execution order |
| `parse_userassist` | NTUSER.DAT | User-launched programs |
| `create_supertimeline` | Disk image | Combined timeline (plaso) |
| `analyze_memory` | Memory dump | Volatility 3 analysis |
| `hash_file` | Any file | MD5/SHA1/SHA256 |

## Quick Start

```bash
# 1. Start SIFT container
docker compose up -d

# 2. Place evidence in ./evidence/

# 3. Install MCP server
cd mcp-server && npm install && npm run build

# 4. Connect to OpenClaw
openclaw mcp add find-evil-sift --command "node mcp-server/dist/index.js"
```

## Self-Correction Protocol

```
Iteration 1: Initial triage
  → Collect artifacts (amcache, prefetch, evtx, mft, registry)
  → Generate initial findings

Self-Evaluation:
  ✓ Timeline consistency (timestamps in logical order?)
  ✓ Corroboration (2+ independent sources per finding?)
  ✓ Hallucination check (evidence supports claims?)

Iteration 2: Fill gaps
  → Re-query specific artifacts for uncorroborated findings
  → Adjust confidence scores
  → Add correction notes

Iteration 3 (if needed): Final verification
  → Cross-reference remaining LOW findings
  → Remove unsupported claims
  → Finalize report
```

## License

MIT
