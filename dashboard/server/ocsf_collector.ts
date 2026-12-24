// Copyright 2026 Erwin R. Pasia (erwin@suosm.com) | SU.OSM Systems (suosm.com)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/**
 * Real-time NVIDIA OpenShell OCSF v1.8.0 & Host Airlock Event Collector.
 *
 * Tails live supervisor container logs (`OCSF-JSON {...}`) and watches host airlock
 * `audit_events.jsonl` streams without any mocked or static telemetry fixtures.
 */

import { spawn, type ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import path from "node:path";

export interface TelemetryEvent {
  id: string;
  timestamp: string;
  source: "ocsf" | "airlock";
  sandbox: string;
  class_uid: number | null;
  category: string;
  decision: "ALLOWED" | "DENIED" | "INFO" | "WITHIN_BOUNDARY" | "EXCEEDS_BOUNDARY" | "VERIFIED_ZERO_KEYS" | "PASS" | "FAIL" | "HALTED";
  summary: string;
  enforcement_layer: string;
  raw: Record<string, unknown>;
}

const TARGET_SANDBOX_ROLES = [
  "ztf-coordinator",
  "ztf-triager",
  "ztf-builder",
  "ztf-verifier",
  "ztf-gatekeeper",
];

function classifyOcsfDecision(payload: Record<string, unknown>): TelemetryEvent["decision"] {
  const combined = `${String(payload.action ?? "")} ${String(payload.disposition ?? "")} ${String(payload.activity_name ?? "")} ${String(payload.status ?? "")}`.toUpperCase();
  const severityId = Number(payload.severity_id ?? 1);
  if (
    combined.includes("DENY")
    || combined.includes("DENIED")
    || combined.includes("BLOCK")
    || combined.includes("REFUSE")
    || combined.includes("FAILURE")
  ) {
    return "DENIED";
  }
  if (combined.includes("ALLOW") || combined.includes("SUCCESS")) {
    return "ALLOWED";
  }
  return severityId >= 3 ? "DENIED" : "INFO";
}

function summarizeOcsfPayload(payload: Record<string, unknown>, classUid: number | null): { summary: string; layer: string } {
  const httpReq = (payload.http_request ?? {}) as Record<string, unknown>;
  const dst = (payload.dst_endpoint ?? {}) as Record<string, unknown>;
  const policyMeta = (payload.policy ?? payload.firewall_rule ?? payload.metadata ?? {}) as Record<string, unknown>;

  if (classUid === 4002 || httpReq.url || httpReq.http_method) {
    const method = String(httpReq.http_method ?? "HTTP");
    const url = String(httpReq.url ?? dst.hostname ?? dst.domain ?? "");
    const engine = String(policyMeta.engine ?? policyMeta.type ?? "OpenShell L7 HTTP Proxy");
    return { summary: `${method} ${url}`.trim(), layer: engine };
  }
  if (classUid === 4001 || dst.hostname || dst.domain || dst.ip) {
    const host = String(dst.hostname ?? dst.domain ?? dst.ip ?? "unknown");
    const port = dst.port ? `:${String(dst.port)}` : "";
    const engine = String(policyMeta.engine ?? policyMeta.type ?? "OpenShell OPA L4");
    return { summary: `NET -> ${host}${port}`, layer: engine };
  }
  const msg = String(payload.message ?? payload.activity_name ?? "OpenShell OCSF event");
  return { summary: msg, layer: String(policyMeta.engine ?? "OpenShell Supervisor") };
}

export function parseOcsfJsonLine(line: string, sandbox: string): TelemetryEvent | null {
  const markerIdx = line.indexOf("OCSF-JSON ");
  if (markerIdx === -1) {
    return null;
  }
  const jsonText = line.slice(markerIdx + "OCSF-JSON ".length).trim();
  if (!jsonText.startsWith("{")) {
    return null;
  }

  let parsed: Record<string, unknown>;
  try {
    const value = JSON.parse(jsonText) as unknown;
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      return null;
    }
    parsed = value as Record<string, unknown>;
  } catch {
    return null;
  }

  const rawUid = parsed.class_uid;
  const classUid = typeof rawUid === "number" ? rawUid : null;
  const { summary, layer } = summarizeOcsfPayload(parsed, classUid);
  const ts = typeof parsed.time === "number"
    ? new Date(parsed.time).toISOString()
    : typeof parsed.time === "string"
      ? parsed.time
      : typeof parsed.timestamp === "string"
        ? parsed.timestamp
        : new Date().toISOString();

  return {
    id: `${ts}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: ts,
    source: "ocsf",
    sandbox,
    class_uid: classUid,
    category: classUid !== null ? `OCSF:${classUid}` : "OCSF",
    decision: classifyOcsfDecision(parsed),
    summary,
    enforcement_layer: layer,
    raw: parsed,
  };
}

export function parseAirlockAuditLine(line: string): TelemetryEvent | null {
  const trimmed = line.trim();
  if (!trimmed.startsWith("{")) {
    return null;
  }
  let parsed: Record<string, unknown>;
  try {
    const val = JSON.parse(trimmed) as unknown;
    if (!val || typeof val !== "object" || Array.isArray(val)) {
      return null;
    }
    parsed = val as Record<string, unknown>;
  } catch {
    return null;
  }

  const decisionRaw = String(parsed.decision ?? "INFO") as TelemetryEvent["decision"];
  const sandbox = String(parsed.sandbox ?? "host");
  const layer = String(parsed.enforcement_layer ?? "Airlock");
  const cmd = String(parsed.command ?? "");
  const detail = String(parsed.detail ?? "");
  const ts = String(parsed.timestamp ?? new Date().toISOString());

  return {
    id: `${ts}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: ts,
    source: "airlock",
    sandbox,
    class_uid: null,
    category: String(parsed.stage ?? "airlock"),
    decision: decisionRaw,
    summary: detail ? `${cmd} — ${detail}` : cmd,
    enforcement_layer: layer,
    raw: parsed,
  };
}

export class OcsfCollector extends EventEmitter {
  ztfRoot: string;
  events: TelemetryEvent[];
  maxEvents: number;
  private children: Map<string, ChildProcess>;
  private fileOffsets: Map<string, number>;
  private pollTimer: ReturnType<typeof setInterval> | null;

  constructor(ztfRoot: string, maxEvents: number = 250) {
    super();
    this.ztfRoot = path.resolve(ztfRoot);
    this.events = [];
    this.maxEvents = maxEvents;
    this.children = new Map();
    this.fileOffsets = new Map();
    this.pollTimer = null;
  }

  start(): void {
    this.scanTargets();
    if (!this.pollTimer) {
      this.pollTimer = setInterval(() => this.scanTargets(), 1000);
    }
  }

  stop(): void {
    if (this.pollTimer) {
      clearInterval(this.pollTimer);
      this.pollTimer = null;
    }
    for (const child of this.children.values()) {
      child.kill("SIGTERM");
    }
    this.children.clear();
  }

  private pushEvent(ev: TelemetryEvent): void {
    this.events.push(ev);
    if (this.events.length > this.maxEvents) {
      this.events.shift();
    }
    this.emit("event", ev);
  }

  private scanTargets(): void {
    this.attachSupervisorContainers();
    this.readLatestAuditFile();
  }

  private attachSupervisorContainers(): void {
    const ps = spawn("docker", ["ps", "--format", "{{.Names}}"], {
      stdio: ["ignore", "pipe", "ignore"],
    });
    let out = "";
    ps.stdout.on("data", (chunk: Buffer) => {
      out += chunk.toString("utf-8");
    });
    ps.on("close", (code: number | null) => {
      if (code !== 0) {
        return;
      }
      const names = out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      for (const containerName of names) {
        if (!containerName.includes("supervisor") || this.children.has(containerName)) {
          continue;
        }
        const matchedRole = TARGET_SANDBOX_ROLES.find((role) => containerName.includes(role));
        if (!matchedRole) {
          continue;
        }
        const follower = spawn("docker", ["logs", "--follow", "--tail", "50", containerName], {
          stdio: ["ignore", "pipe", "pipe"],
        });
        this.children.set(containerName, follower);

        const handleChunk = (buf: Buffer): void => {
          for (const line of buf.toString("utf-8").split(/\r?\n/)) {
            const ev = parseOcsfJsonLine(line, matchedRole);
            if (ev) {
              this.pushEvent(ev);
            }
          }
        };
        follower.stdout.on("data", handleChunk);
        follower.stderr.on("data", handleChunk);
        follower.on("close", () => {
          this.children.delete(containerName);
        });
      }
    });
    ps.on("error", () => {
      // Docker may be unavailable in restricted offline unit test sandboxes.
    });
  }

  private readLatestAuditFile(): void {
    const latestFile = path.join(this.ztfRoot, "runtime", "latest_run.txt");
    if (!fs.existsSync(latestFile)) {
      return;
    }
    const runId = fs.readFileSync(latestFile, "utf-8").trim();
    if (!runId) {
      return;
    }
    const auditPath = path.join(this.ztfRoot, "runtime", "artifacts", runId, "audit_events.jsonl");
    if (!fs.existsSync(auditPath)) {
      return;
    }

    const stat = fs.statSync(auditPath);
    const prevOffset = this.fileOffsets.get(auditPath) ?? 0;
    if (stat.size <= prevOffset) {
      return;
    }

    const fd = fs.openSync(auditPath, "r");
    try {
      const length = stat.size - prevOffset;
      const buffer = Buffer.alloc(length);
      fs.readSync(fd, buffer, 0, length, prevOffset);
      this.fileOffsets.set(auditPath, stat.size);
      for (const line of buffer.toString("utf-8").split(/\r?\n/)) {
        const ev = parseAirlockAuditLine(line);
        if (ev) {
          this.pushEvent(ev);
        }
      }
    } finally {
      fs.closeSync(fd);
    }
  }
}
