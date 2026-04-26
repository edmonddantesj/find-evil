/**
 * Find Evil — Self-Correcting Triage Pipeline
 *
 * This module defines the triage workflow:
 * 1. Initial artifact collection
 * 2. Analysis & finding generation
 * 3. Self-evaluation (consistency, gaps, hallucination check)
 * 4. Re-analysis with corrections
 * 5. Confidence scoring & final report
 */

// ─── Types ────────────────────────────────────────────────────────

export interface TriageConfig {
  caseId: string;
  evidencePath: string;
  maxIterations: number;
  artifacts: ArtifactType[];
}

export type ArtifactType =
  | "amcache"
  | "prefetch"
  | "evtx_security"
  | "evtx_system"
  | "mft"
  | "registry_run"
  | "registry_services"
  | "shimcache"
  | "userassist"
  | "memory";

export type FindingCategory =
  | "execution"
  | "persistence"
  | "lateral_movement"
  | "exfiltration"
  | "initial_access"
  | "privilege_escalation"
  | "defense_evasion"
  | "command_and_control";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";

export interface Evidence {
  source: string;
  tool: string;
  detail: string;
  timestamp?: string;
}

export interface Finding {
  id: string;
  category: FindingCategory;
  severity: Severity;
  confidence: Confidence;
  summary: string;
  evidence: Evidence[];
  corrected: boolean;
  correctionNote: string | null;
}

export interface AuditEntry {
  iteration: number;
  step: string;
  action: string;
  result: string;
  timestamp: string;
}

export interface TriageReport {
  caseId: string;
  triageDate: string;
  iterations: number;
  findings: Finding[];
  gaps: string[];
  auditTrail: AuditEntry[];
}

// ─── Artifact → Tool Mapping ──────────────────────────────────────

export const ARTIFACT_TOOL_MAP: Record<ArtifactType, { tool: string; defaultArgs: Record<string, unknown> }> = {
  amcache: {
    tool: "get_amcache",
    defaultArgs: { evidencePath: "Windows/appcompat/Programs/Amcache.hve" },
  },
  prefetch: {
    tool: "analyze_prefetch",
    defaultArgs: { evidencePath: "Windows/Prefetch" },
  },
  evtx_security: {
    tool: "parse_evtx_logs",
    defaultArgs: {
      evidencePath: "Windows/System32/winevt/Logs/Security.evtx",
      eventIds: [4624, 4625, 4648, 4672, 4688, 4689, 4697, 4698, 4720, 7045],
      limit: 500,
    },
  },
  evtx_system: {
    tool: "parse_evtx_logs",
    defaultArgs: {
      evidencePath: "Windows/System32/winevt/Logs/System.evtx",
      eventIds: [7034, 7035, 7036, 7040, 7045],
      limit: 200,
    },
  },
  mft: {
    tool: "extract_mft_timeline",
    defaultArgs: { evidencePath: "$MFT" },
  },
  registry_run: {
    tool: "extract_registry_keys",
    defaultArgs: {
      evidencePath: "Windows/System32/config/SOFTWARE",
      keyPath: "Microsoft\\Windows\\CurrentVersion\\Run",
    },
  },
  registry_services: {
    tool: "extract_registry_keys",
    defaultArgs: {
      evidencePath: "Windows/System32/config/SYSTEM",
      keyPath: "ControlSet001\\Services",
    },
  },
  shimcache: {
    tool: "parse_shimcache",
    defaultArgs: { evidencePath: "Windows/System32/config/SYSTEM" },
  },
  userassist: {
    tool: "parse_userassist",
    defaultArgs: { evidencePath: "Users/*/NTUSER.DAT" },
  },
  memory: {
    tool: "analyze_memory",
    defaultArgs: { evidencePath: "memory.dmp", plugin: "windows.pslist" },
  },
};

// ─── Self-Evaluation Checks ──────────────────────────────────────

export interface EvalResult {
  passed: boolean;
  issues: string[];
  suggestedActions: string[];
}

/**
 * Check 1: Timeline Consistency
 * Verify that timestamps in findings form a logical sequence
 * and don't contradict each other.
 */
export function checkTimelineConsistency(findings: Finding[]): EvalResult {
  const issues: string[] = [];
  const suggestedActions: string[] = [];

  const timestamped = findings
    .flatMap((f) => f.evidence.filter((e) => e.timestamp).map((e) => ({ finding: f.id, ts: e.timestamp! })))
    .sort((a, b) => a.ts.localeCompare(b.ts));

  // Check for findings that claim causality but have reversed timestamps
  for (let i = 0; i < timestamped.length - 1; i++) {
    const current = timestamped[i];
    const next = timestamped[i + 1];
    if (current.finding === next.finding) continue;

    // Flag if initial_access is timestamped after lateral_movement
    const currentFinding = findings.find((f) => f.id === current.finding);
    const nextFinding = findings.find((f) => f.id === next.finding);
    if (
      currentFinding?.category === "lateral_movement" &&
      nextFinding?.category === "initial_access" &&
      current.ts < next.ts
    ) {
      issues.push(
        `Timeline inversion: lateral_movement (${current.finding}) at ${current.ts} before initial_access (${next.finding}) at ${next.ts}`
      );
      suggestedActions.push(`Re-examine initial_access evidence for ${next.finding}`);
    }
  }

  // Check for evidence with no timestamps
  const noTimestamp = findings.filter(
    (f) => f.evidence.length > 0 && f.evidence.every((e) => !e.timestamp)
  );
  if (noTimestamp.length > 0) {
    issues.push(`${noTimestamp.length} finding(s) have no timestamped evidence: ${noTimestamp.map((f) => f.id).join(", ")}`);
    suggestedActions.push("Re-query artifacts with timestamp extraction for: " + noTimestamp.map((f) => f.id).join(", "));
  }

  return { passed: issues.length === 0, issues, suggestedActions };
}

/**
 * Check 2: Corroboration
 * Findings should be supported by 2+ independent artifact sources.
 * Single-source findings get LOW confidence.
 */
export function checkCorroboration(findings: Finding[]): EvalResult {
  const issues: string[] = [];
  const suggestedActions: string[] = [];

  for (const f of findings) {
    const sources = new Set(f.evidence.map((e) => e.source));
    if (sources.size < 2 && f.confidence !== "low") {
      issues.push(`${f.id} claims ${f.confidence} confidence but has only ${sources.size} source(s): ${[...sources].join(", ")}`);
      suggestedActions.push(`Downgrade ${f.id} to LOW or find corroborating evidence from: ${getSuggestedSources(f.category, sources)}`);
    }
  }

  return { passed: issues.length === 0, issues, suggestedActions };
}

/**
 * Check 3: Hallucination Detection
 * Flag findings that make claims not directly supported by evidence data.
 */
export function checkHallucination(findings: Finding[]): EvalResult {
  const issues: string[] = [];
  const suggestedActions: string[] = [];

  for (const f of findings) {
    // Finding with no evidence at all
    if (f.evidence.length === 0) {
      issues.push(`${f.id} has NO evidence — possible hallucination`);
      suggestedActions.push(`Remove ${f.id} or re-query artifacts to find supporting data`);
      continue;
    }

    // Evidence detail is too vague
    for (const e of f.evidence) {
      if (e.detail.length < 20) {
        issues.push(`${f.id} evidence from ${e.source} is too vague: "${e.detail}"`);
        suggestedActions.push(`Re-query ${e.tool} with more specific parameters for ${f.id}`);
      }
    }
  }

  return { passed: issues.length === 0, issues, suggestedActions };
}

function getSuggestedSources(category: FindingCategory, existing: Set<string>): string {
  const suggestions: Record<FindingCategory, string[]> = {
    execution: ["amcache", "prefetch", "shimcache", "userassist", "evtx_security"],
    persistence: ["registry_run", "registry_services", "evtx_system", "shimcache"],
    lateral_movement: ["evtx_security", "mft", "registry_services"],
    exfiltration: ["mft", "evtx_security", "memory"],
    initial_access: ["evtx_security", "mft", "prefetch", "amcache"],
    privilege_escalation: ["evtx_security", "registry_services", "memory"],
    defense_evasion: ["evtx_security", "mft", "shimcache", "amcache"],
    command_and_control: ["memory", "evtx_security", "mft"],
  };

  return (suggestions[category] ?? []).filter((s) => !existing.has(s)).join(", ");
}

// ─── Pipeline Orchestrator ────────────────────────────────────────

export function createTriageReport(caseId: string): TriageReport {
  return {
    caseId,
    triageDate: new Date().toISOString(),
    iterations: 0,
    findings: [],
    gaps: [],
    auditTrail: [],
  };
}

export function addAuditEntry(
  report: TriageReport,
  iteration: number,
  step: string,
  action: string,
  result: string
): void {
  report.auditTrail.push({
    iteration,
    step,
    action,
    result,
    timestamp: new Date().toISOString(),
  });
}

export function runSelfEvaluation(findings: Finding[]): {
  allPassed: boolean;
  results: Record<string, EvalResult>;
} {
  const results = {
    timelineConsistency: checkTimelineConsistency(findings),
    corroboration: checkCorroboration(findings),
    hallucinationCheck: checkHallucination(findings),
  };

  const allPassed = Object.values(results).every((r) => r.passed);
  return { allPassed, results };
}
