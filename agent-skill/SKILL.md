---
name: find-evil-triage
description: Self-correcting DFIR triage agent using SIFT tools via typed MCP boundary
version: 0.1.0
metadata:
  filePattern: []
  bashPattern: []
---

# Find Evil — Self-Correcting Triage Agent

Automated DFIR triage pipeline that uses SANS SIFT Workstation tools through a purpose-built MCP server. The agent performs initial analysis, self-evaluates for gaps and hallucinations, then re-analyzes with corrections.

## Architecture

```
Agent Loop (this skill)
  │
  ├── Step 1: Initial Triage
  │   └── MCP: get_amcache, analyze_prefetch, parse_evtx_logs, extract_mft_timeline
  │
  ├── Step 2: Self-Evaluation
  │   └── Check: timeline consistency, evidence gaps, unsupported claims
  │
  ├── Step 3: Gap Identification
  │   └── List: missing artifacts, unchecked IOCs, timeline holes
  │
  ├── Step 4: Re-Analysis (adjusted)
  │   └── MCP: targeted tool calls to fill gaps
  │
  └── Step 5: Confidence Scoring
      └── Output: structured report with confidence per finding
```

## MCP Server Tools Available

| Tool | Purpose | Key Output |
|------|---------|------------|
| `get_amcache` | Program execution evidence | SHA1, path, first run |
| `extract_mft_timeline` | Filesystem timeline | Create/modify/access/delete times |
| `analyze_prefetch` | Execution history | Run count, last run, files accessed |
| `parse_evtx_logs` | Windows event logs | Security/system/app events |
| `extract_registry_keys` | Registry analysis | Run keys, services, user activity |
| `parse_shimcache` | AppCompatCache | Execution order evidence |
| `parse_userassist` | User-launched programs | Run/focus counts |
| `create_supertimeline` | Combined timeline | All artifact sources merged |
| `analyze_memory` | Memory forensics | Processes, network, DLLs, malfind |
| `hash_file` | File hashing | MD5/SHA1/SHA256 for IOC matching |

## Self-Correction Protocol

Each iteration:
1. Produce findings with evidence citations
2. For each finding, verify:
   - Is the timestamp consistent with the timeline?
   - Is there corroborating evidence from a second artifact?
   - Am I making assumptions not supported by data?
3. Score confidence: HIGH (2+ artifacts), MEDIUM (1 artifact), LOW (inference only)
4. Re-run with adjusted queries if gaps found
5. Max 3 iterations (diminishing returns after that)

## Output Format

```json
{
  "caseId": "string",
  "triageDate": "ISO8601",
  "iterations": 2,
  "findings": [
    {
      "id": "F001",
      "category": "execution|persistence|lateral_movement|exfiltration|initial_access",
      "severity": "critical|high|medium|low|info",
      "confidence": "high|medium|low",
      "summary": "string",
      "evidence": [
        { "source": "amcache", "detail": "...", "timestamp": "..." }
      ],
      "corrected": false,
      "correctionNote": null
    }
  ],
  "gaps": ["string"],
  "auditTrail": [
    { "iteration": 1, "action": "...", "result": "..." }
  ]
}
```

## Usage

```bash
# Build and start the SIFT container
docker compose up -d --build

# Start MCP server
cd mcp-server && npm install && npm run build && npm start

# Connect via OpenClaw
openclaw mcp add find-evil-sift --command "node mcp-server/dist/index.js"
```

## Runtime Notes

- `create_supertimeline` relies on apt-packaged `python3-plaso` / `python3-dfvfs`
- `get_amcache` and `parse_shimcache` currently route through `regripper`
- `analyze_prefetch` currently routes through `pyscca`
- `analyze_memory` invokes Volatility as `vol`
- `extract_mft_timeline` invokes AnalyzeMFT as `analyzemft`

## Constraints

- NO `execute_shell_cmd` — agent cannot run arbitrary commands
- NO destructive operations — all tools are read-only
- All evidence paths are sandboxed to the evidence mount
- Max 3 self-correction iterations per triage run
- Every claim must cite specific artifact + timestamp
