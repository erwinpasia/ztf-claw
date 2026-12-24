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
 * Live 5-Agent Split-Screen Mission Control HTTP + SSE server (port 3100).
 * Zero third-party npm dependencies; runs directly on Node 22 via --experimental-strip-types.
 */

import { spawn } from "node:child_process";
import fs from "node:fs";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { OcsfCollector, type TelemetryEvent } from "./ocsf_collector.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ZTF_ROOT = path.resolve(__dirname, "../..");
const ROLES = ["coordinator", "triager", "builder", "verifier", "gatekeeper"] as const;

export interface DashboardHandle {
  server: http.Server;
  collector: OcsfCollector;
  url: string;
  close: () => Promise<void>;
}

function readJsonSafe(filePath: string): unknown {
  if (!fs.existsSync(filePath)) {
    return null;
  }
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf-8")) as unknown;
  } catch {
    return null;
  }
}

function readTextSafe(filePath: string): string {
  return fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf-8") : "";
}

function loadLatestRunState(ztfRoot: string): Record<string, unknown> {
  const latestFile = path.join(ztfRoot, "runtime", "latest_run.txt");
  const runId = fs.existsSync(latestFile) ? fs.readFileSync(latestFile, "utf-8").trim() : "";
  if (!runId) {
    return { run_id: null, artifacts: {} };
  }
  const dir = path.join(ztfRoot, "runtime", "artifacts", runId);
  return {
    run_id: runId,
    artifacts: {
      coordinator_plan: readJsonSafe(path.join(dir, "00_coordinator_plan.json")),
      triage_spec: readJsonSafe(path.join(dir, "01_triage_spec.json")),
      analysis_report: readTextSafe(path.join(dir, "02_analysis_report.md")),
      candidate_patch: readTextSafe(path.join(dir, "02_candidate.patch")),
      verification_report: readJsonSafe(path.join(dir, "03_verification_report.json")),
      prover_receipt: readJsonSafe(path.join(dir, "03b_prover_receipt.json")),
      release_bundle: readJsonSafe(path.join(dir, "04_release_bundle.json")),
      pr_receipt: readJsonSafe(path.join(dir, "04_pr_receipt.json")),
      gatekeeper_env_keys: readTextSafe(path.join(dir, "gatekeeper_env_keys.txt")),
    },
  };
}

function loadPolicies(ztfRoot: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const role of ROLES) {
    const pol = path.join(ztfRoot, "policies", `${role}.policy.yaml`);
    const bnd = path.join(ztfRoot, "policies", "boundaries", `${role}.boundary.yaml`);
    if (fs.existsSync(pol)) {
      out[`${role}.policy.yaml`] = fs.readFileSync(pol, "utf-8");
    }
    if (fs.existsSync(bnd)) {
      out[`${role}.boundary.yaml`] = fs.readFileSync(bnd, "utf-8");
    }
  }
  return out;
}

function readRequestBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf-8")));
    req.on("error", reject);
  });
}

export async function createDashboardServer(options: {
  ztfRoot?: string;
  host?: string;
  port?: number;
  enableCollector?: boolean;
} = {}): Promise<DashboardHandle> {
  const ztfRoot = path.resolve(options.ztfRoot ?? process.env.ZTF_ROOT ?? DEFAULT_ZTF_ROOT);
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? Number(process.env.PORT ?? "3100");
  const collector = new OcsfCollector(ztfRoot);
  if (options.enableCollector !== false) {
    collector.start();
  }

  const sseClients = new Set<ServerResponse>();
  const onEvent = (ev: TelemetryEvent): void => {
    const frame = `data: ${JSON.stringify(ev)}\n\n`;
    for (const res of sseClients) {
      res.write(frame);
    }
  };
  collector.on("event", onEvent);

  const webHtmlPath = path.join(ztfRoot, "dashboard", "web", "index.html");
  let activeRunProc: ReturnType<typeof spawn> | null = null;

  const sendJson = (res: ServerResponse, code: number, payload: unknown): void => {
    const buf = Buffer.from(JSON.stringify(payload, null, 2), "utf-8");
    res.writeHead(code, {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": String(buf.length),
    });
    res.end(buf);
  };

  const server = http.createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const urlPath = (req.url ?? "/").split("?")[0];

    if (req.method === "GET" && urlPath === "/") {
      const html = fs.existsSync(webHtmlPath)
        ? fs.readFileSync(webHtmlPath)
        : Buffer.from("<h1>ZTF-Claw Dashboard UI missing</h1>", "utf-8");
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Length": String(html.length),
      });
      res.end(html);
      return;
    }

    if (req.method === "GET" && urlPath === "/api/events/stream") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
      });
      res.write(`data: ${JSON.stringify({ type: "connected", count: collector.events.length })}\n\n`);
      for (const existing of collector.events) {
        res.write(`data: ${JSON.stringify(existing)}\n\n`);
      }
      sseClients.add(res);
      req.on("close", () => {
        sseClients.delete(res);
      });
      return;
    }

    if (req.method === "GET" && urlPath === "/api/state") {
      sendJson(res, 200, {
        ...loadLatestRunState(ztfRoot),
        events: collector.events,
        running: activeRunProc !== null,
      });
      return;
    }

    if (req.method === "GET" && urlPath === "/api/policies") {
      sendJson(res, 200, loadPolicies(ztfRoot));
      return;
    }

    if (req.method === "POST" && urlPath === "/api/runs/trigger") {
      if (activeRunProc !== null) {
        sendJson(res, 409, { error: "A pipeline run is already in progress" });
        return;
      }

      let body: Record<string, unknown>;
      try {
        const rawBody = await readRequestBody(req);
        const parsed = rawBody.trim() ? (JSON.parse(rawBody) as unknown) : {};
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          sendJson(res, 400, { error: "Request body must be a JSON object" });
          return;
        }
        body = parsed as Record<string, unknown>;
      } catch {
        sendJson(res, 400, { error: "Invalid JSON payload" });
        return;
      }

      const repo = String(body.repo ?? "").trim();
      const task = String(body.task ?? "").trim();
      const githubRepo = String(body.github_repo ?? "").trim();
      const issue = body.issue !== undefined && body.issue !== null && String(body.issue).trim() !== ""
        ? String(body.issue).trim()
        : "";
      const testCmd = String(body.test_cmd ?? "").trim();
      const targetFiles = String(body.target_files ?? "").trim();
      const publishPr = Boolean(body.publish_pr);

      if (!repo) {
        sendJson(res, 400, { error: "Field 'repo' (local Git repository path) is required" });
        return;
      }
      if (!task && !(githubRepo && issue)) {
        sendJson(res, 400, { error: "Provide either 'task' or both 'github_repo' and 'issue'" });
        return;
      }

      const orchScript = path.join(ztfRoot, "openclaw", "skills", "ztf-openshell-pipeline", "orchestrator.py");
      const cliArgs = [orchScript, "--ztf-root", ztfRoot, "--repo", repo];
      if (task) cliArgs.push("--task", task);
      if (githubRepo) cliArgs.push("--github-repo", githubRepo);
      if (issue) cliArgs.push("--issue", issue);
      if (testCmd) cliArgs.push("--test-cmd", testCmd);
      if (targetFiles) cliArgs.push("--target-files", targetFiles);
      if (publishPr) cliArgs.push("--publish-pr");

      activeRunProc = spawn("python3", cliArgs, {
        stdio: ["ignore", "pipe", "pipe"],
      });
      activeRunProc.on("close", () => {
        activeRunProc = null;
      });
      sendJson(res, 202, { status: "started", orchestrator: orchScript, repo });
      return;
    }

    sendJson(res, 404, { error: `Unknown route: ${urlPath}` });
  });

  await new Promise<void>((resolve) => {
    server.listen(port, host, () => resolve());
  });

  const addr = server.address();
  const boundPort = typeof addr === "object" && addr ? addr.port : port;
  const url = `http://${host}:${boundPort}`;

  const close = async (): Promise<void> => {
    collector.off("event", onEvent);
    collector.stop();
    for (const client of sseClients) {
      client.end();
    }
    sseClients.clear();
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  };

  return { server, collector, url, close };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const handle = await createDashboardServer();
  console.log(`ZTF-Claw 5-Agent Split-Screen OCSF Dashboard listening on ${handle.url}`);
  const shutdown = async (): Promise<void> => {
    await handle.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
