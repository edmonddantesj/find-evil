/**
 * SIFT tool executor — runs typed forensic commands inside the SIFT container.
 *
 * SECURITY: No shell escape. Every tool maps to a fixed command template.
 * The agent CANNOT execute arbitrary commands.
 */

import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const CONTAINER_NAME = process.env.SIFT_CONTAINER ?? "sift-workstation";
const EVIDENCE_MOUNT = process.env.EVIDENCE_PATH ?? "/evidence";
const TIMEOUT_MS = 60_000;

/** Run a fixed command inside the SIFT container. No shell interpolation. */
export async function runSiftCommand(
  args: string[],
  options?: { timeout?: number }
): Promise<{ stdout: string; stderr: string }> {
  const timeout = options?.timeout ?? TIMEOUT_MS;
  try {
    const result = await execFileAsync(
      "docker",
      ["exec", CONTAINER_NAME, ...args],
      { timeout, maxBuffer: 50 * 1024 * 1024 }
    );
    return { stdout: result.stdout, stderr: result.stderr };
  } catch (err: unknown) {
    const e = err as { stdout?: string; stderr?: string; message?: string };
    throw new Error(
      `SIFT command failed: ${args.join(" ")}\n` +
        `stderr: ${e.stderr ?? ""}\n` +
        `message: ${e.message ?? "unknown"}`
    );
  }
}

/**
 * Validate and resolve an evidence path.
 * Prevents path traversal outside the evidence mount.
 */
export function resolveEvidencePath(relativePath: string): string {
  // Strip leading slashes and normalize
  const cleaned = relativePath.replace(/^\/+/, "").replace(/\.\./g, "");
  return `${EVIDENCE_MOUNT}/${cleaned}`;
}
