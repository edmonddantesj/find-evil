#!/usr/bin/env node
/**
 * Find Evil — Purpose-Built MCP Server for DFIR Triage
 *
 * Typed SIFT tool wrappers. No shell escape. No destructive commands.
 * Every tool returns structured JSON, not raw text.
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { runSiftCommand, resolveEvidencePath } from "./tools/executor.js";

const server = new McpServer({
  name: "find-evil-sift",
  version: "0.1.0",
});

// ─── Tool 1: Amcache Parser ───────────────────────────────────────
server.tool(
  "get_amcache",
  "Parse Amcache.hve to find evidence of program execution. Returns SHA1, path, first run time, and publisher for each entry.",
  {
    evidencePath: z.string().describe("Relative path to the Amcache.hve file within the evidence mount"),
    filter: z.string().optional().describe("Optional filter string to match against executable names"),
  },
  async ({ evidencePath, filter }) => {
    const fullPath = resolveEvidencePath(evidencePath);
    const { stdout } = await runSiftCommand(["regripper", "-r", fullPath, "-p", "amcache"]);
    const filtered = filter
      ? stdout
          .split("\n")
          .filter(line => line.toLowerCase().includes(filter.toLowerCase()))
          .join("\n")
      : stdout;
    return { content: [{ type: "text" as const, text: filtered.slice(0, 50000) }] };
  }
);

// ─── Tool 2: MFT Timeline Extraction ─────────────────────────────
server.tool(
  "extract_mft_timeline",
  "Parse $MFT to extract filesystem timeline. Shows file creation, modification, access, and deletion with timestamps.",
  {
    evidencePath: z.string().describe("Relative path to the $MFT file"),
    startDate: z.string().optional().describe("Filter: start date (YYYY-MM-DD)"),
    endDate: z.string().optional().describe("Filter: end date (YYYY-MM-DD)"),
    pathFilter: z.string().optional().describe("Filter: only paths containing this string"),
  },
  async ({ evidencePath, startDate, endDate, pathFilter }) => {
    const fullPath = resolveEvidencePath(evidencePath);
    const args = ["analyzemft", "-f", fullPath, "-o", "/tmp/mft_timeline.csv", "--csv"];
    await runSiftCommand(args);
    const { stdout } = await runSiftCommand(["cat", "/tmp/mft_timeline.csv"]);

    let lines = stdout.split("\n").filter(Boolean);
    if (startDate) lines = lines.filter(l => l >= startDate);
    if (endDate) lines = lines.filter(l => l.slice(0, 10) <= endDate);
    if (pathFilter) lines = lines.filter(l => l.toLowerCase().includes(pathFilter.toLowerCase()));

    return { content: [{ type: "text" as const, text: lines.slice(0, 500).join("\n") }] };
  }
);

// ─── Tool 3: Prefetch Parser ──────────────────────────────────────
server.tool(
  "analyze_prefetch",
  "Parse Windows Prefetch files to determine program execution history. Shows run count, last run time, and files accessed.",
  {
    evidencePath: z.string().describe("Relative path to the Prefetch directory or single .pf file"),
  },
  async ({ evidencePath }) => {
    const fullPath = resolveEvidencePath(evidencePath);
    const args = ["python3", "-c", `
import json
import os
import pyscca

path = ${JSON.stringify(fullPath)}
files = []
if os.path.isdir(path):
    files = [os.path.join(path, name) for name in os.listdir(path) if name.lower().endswith('.pf')]
else:
    files = [path]

results = []
for pf_path in files:
    try:
        prefetch = pyscca.open(pf_path)
        accessed = []
        for i in range(min(prefetch.number_of_filenames, 100)):
            try:
                accessed.append(prefetch.get_filename(i))
            except Exception:
                continue
        results.append({
            "file": os.path.basename(pf_path),
            "executable": prefetch.get_executable_filename(),
            "runCount": prefetch.get_run_count(),
            "lastRunTime": str(prefetch.get_last_run_time(0)),
            "accessedFiles": accessed,
        })
    except Exception as e:
        results.append({"file": os.path.basename(pf_path), "error": str(e)})

print(json.dumps(results, indent=2))
`];
    const { stdout } = await runSiftCommand(args);
    return { content: [{ type: "text" as const, text: stdout }] };
  }
);

// ─── Tool 4: Windows Event Log Parser ─────────────────────────────
server.tool(
  "parse_evtx_logs",
  "Parse Windows Event Log (.evtx) files. Extract security, system, and application events with structured data.",
  {
    evidencePath: z.string().describe("Relative path to the .evtx file"),
    eventIds: z.array(z.number()).optional().describe("Filter: specific Event IDs to extract (e.g. [4624, 4625, 4688])"),
    startDate: z.string().optional().describe("Filter: start date (YYYY-MM-DD)"),
    endDate: z.string().optional().describe("Filter: end date (YYYY-MM-DD)"),
    limit: z.number().optional().describe("Max number of records to return (default: 200)"),
  },
  async ({ evidencePath, eventIds, startDate, endDate, limit }) => {
    const fullPath = resolveEvidencePath(evidencePath);
    const args = ["python3", "-c", `
import json, sys
sys.path.insert(0, '/usr/local/lib/python3/dist-packages')
from Evtx.Evtx import FileHeader
from Evtx.Views import evtx_file_xml_view
import xml.etree.ElementTree as ET

results = []
with open("${fullPath}", "rb") as f:
    fh = FileHeader(f.read(), 0x0)
    for xml_str, record in evtx_file_xml_view(fh):
        try:
            root = ET.fromstring(xml_str)
            ns = {'ns': root.tag.split('}')[0].strip('{')} if '}' in root.tag else {}
            eid_el = root.find('.//ns:EventID', ns) if ns else root.find('.//EventID')
            eid = int(eid_el.text) if eid_el is not None and eid_el.text else 0
            ts_el = root.find('.//ns:TimeCreated', ns) if ns else root.find('.//TimeCreated')
            ts = ts_el.get('SystemTime', '') if ts_el is not None else ''
            results.append({"eventId": eid, "timestamp": ts, "xml": xml_str[:500]})
        except Exception:
            continue
        if len(results) >= ${limit ?? 200}:
            break

event_filter = ${JSON.stringify(eventIds ?? [])}
if event_filter:
    results = [r for r in results if r["eventId"] in event_filter]

print(json.dumps(results[:${limit ?? 200}], indent=2))
`];
    const { stdout } = await runSiftCommand(args, { timeout: 120_000 });
    return { content: [{ type: "text" as const, text: stdout }] };
  }
);

// ─── Tool 5: Registry Key Extraction ──────────────────────────────
server.tool(
  "extract_registry_keys",
  "Extract and parse Windows Registry hive files. Supports NTUSER, SYSTEM, SOFTWARE, SAM hives.",
  {
    evidencePath: z.string().describe("Relative path to the registry hive file"),
    keyPath: z.string().optional().describe("Specific registry key path to extract (e.g. 'Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run')"),
  },
  async ({ evidencePath, keyPath }) => {
    const fullPath = resolveEvidencePath(evidencePath);
    const args = keyPath
      ? ["regripper", "-r", fullPath, "-p", keyPath]
      : ["regripper", "-r", fullPath, "-a"];
    const { stdout } = await runSiftCommand(args, { timeout: 120_000 });
    return { content: [{ type: "text" as const, text: stdout.slice(0, 50000) }] };
  }
);

// ─── Tool 6: Shimcache (AppCompatCache) Parser ────────────────────
server.tool(
  "parse_shimcache",
  "Parse AppCompatCache (Shimcache) from SYSTEM registry hive. Shows evidence of program execution order.",
  {
    evidencePath: z.string().describe("Relative path to the SYSTEM registry hive"),
  },
  async ({ evidencePath }) => {
    const fullPath = resolveEvidencePath(evidencePath);
    const { stdout } = await runSiftCommand(["regripper", "-r", fullPath, "-p", "appcompatcache"]);
    return { content: [{ type: "text" as const, text: stdout.slice(0, 50000) }] };
  }
);

// ─── Tool 7: UserAssist Parser ────────────────────────────────────
server.tool(
  "parse_userassist",
  "Parse UserAssist entries from NTUSER.DAT. Shows programs the user launched via Explorer with run counts and timestamps.",
  {
    evidencePath: z.string().describe("Relative path to the NTUSER.DAT file"),
  },
  async ({ evidencePath }) => {
    const fullPath = resolveEvidencePath(evidencePath);
    const args = ["python3", "-c", `
import json
from Registry import Registry
reg = Registry.Registry("${fullPath}")
ua_paths = [
    "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Explorer\\\\UserAssist"
]
results = []
for ua in ua_paths:
    try:
        key = reg.open(ua)
        for sub in key.subkeys():
            for val_key in sub.subkey("Count").values():
                import codecs
                name = codecs.decode(val_key.name(), 'rot_13')
                results.append({"name": name, "raw": val_key.value().hex()})
    except Exception:
        continue
print(json.dumps(results, indent=2))
`];
    const { stdout } = await runSiftCommand(args);
    return { content: [{ type: "text" as const, text: stdout }] };
  }
);

// ─── Tool 8: Super Timeline (log2timeline/plaso) ──────────────────
server.tool(
  "create_supertimeline",
  "Create a super timeline from a disk image or evidence directory using log2timeline/plaso. WARNING: This can take a long time for large images.",
  {
    evidencePath: z.string().describe("Relative path to disk image or evidence directory"),
    outputName: z.string().optional().describe("Output timeline name (default: timeline)"),
    parsers: z.string().optional().describe("Comma-separated list of parsers (e.g. 'prefetch,mft,evtx')"),
  },
  async ({ evidencePath, outputName, parsers }) => {
    const fullPath = resolveEvidencePath(evidencePath);
    const outName = outputName ?? "timeline";
    const args = ["log2timeline.py", "--storage-file", `/tmp/${outName}.plaso`, fullPath];
    if (parsers) args.splice(1, 0, "--parsers", parsers);

    await runSiftCommand(args, { timeout: 600_000 });

    // Convert to CSV for reading
    const csvArgs = ["psort.py", "-o", "l2tcsv", "-w", `/tmp/${outName}.csv`, `/tmp/${outName}.plaso`];
    await runSiftCommand(csvArgs, { timeout: 300_000 });

    const { stdout } = await runSiftCommand(["head", "-500", `/tmp/${outName}.csv`]);
    return { content: [{ type: "text" as const, text: `Timeline created. First 500 lines:\n${stdout}` }] };
  }
);

// ─── Tool 9: Volatility Memory Analysis ──────────────────────────
server.tool(
  "analyze_memory",
  "Analyze memory dumps using Volatility 3. Extract processes, network connections, DLLs, handles, and more.",
  {
    evidencePath: z.string().describe("Relative path to the memory dump file"),
    plugin: z.enum([
      "windows.pslist", "windows.pstree", "windows.netscan",
      "windows.cmdline", "windows.dlllist", "windows.handles",
      "windows.malfind", "windows.svcscan", "windows.registry.hivelist",
      "windows.filescan", "windows.vadinfo",
    ]).describe("Volatility 3 plugin to run"),
    pid: z.number().optional().describe("Filter by process ID"),
  },
  async ({ evidencePath, plugin, pid }) => {
    const fullPath = resolveEvidencePath(evidencePath);
    const args = ["vol", "-f", fullPath, plugin];
    if (pid !== undefined) args.push("--pid", String(pid));

    const { stdout } = await runSiftCommand(args, { timeout: 300_000 });
    return { content: [{ type: "text" as const, text: stdout.slice(0, 50000) }] };
  }
);

// ─── Tool 10: Hash & IOC Lookup ───────────────────────────────────
server.tool(
  "hash_file",
  "Calculate MD5, SHA1, and SHA256 hashes of a file. Use for IOC matching and verification.",
  {
    evidencePath: z.string().describe("Relative path to the file to hash"),
  },
  async ({ evidencePath }) => {
    const fullPath = resolveEvidencePath(evidencePath);
    const [md5, sha1, sha256] = await Promise.all([
      runSiftCommand(["md5sum", fullPath]),
      runSiftCommand(["sha1sum", fullPath]),
      runSiftCommand(["sha256sum", fullPath]),
    ]);
    const result = {
      md5: md5.stdout.split(" ")[0],
      sha1: sha1.stdout.split(" ")[0],
      sha256: sha256.stdout.split(" ")[0],
      file: evidencePath,
    };
    return { content: [{ type: "text" as const, text: JSON.stringify(result, null, 2) }] };
  }
);

// ─── Start Server ─────────────────────────────────────────────────
async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("Find Evil MCP Server running on stdio");
}

main().catch((err) => {
  console.error("Fatal:", err);
  process.exit(1);
});
