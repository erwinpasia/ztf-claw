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
 * Unit and HTTP integration tests for ZTF-Claw's 5-agent OCSF collector and SSE dashboard server.
 */

import assert from "node:assert/strict";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { createDashboardServer } from "./index.ts";
import { parseOcsfJsonLine } from "./ocsf_collector.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ZTF_ROOT = path.resolve(__dirname, "../..");

function httpRequestDirect(
  urlStr: string,
  method: string = "GET",
  body?: string,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const headers: Record<string, string> = {};
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = String(Buffer.byteLength(body));
    }
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: Number(parsed.port),
        path: parsed.pathname + parsed.search,
        method,
        headers,
      },
      (res) => {
        let out = "";
        res.setEncoding("utf-8");
        res.on("data", (chunk) => {
          out += chunk;
        });
        res.on("end", () => {
          resolve({ status: res.statusCode ?? 0, body: out });
        });
      },
    );
    req.on("error", reject);
    if (body !== undefined) {
      req.write(body);
    }
    req.end();
  });
}

test("parseOcsfJsonLine parses real OpenShell OCSF v1.8.0 class_uid 4001 and 4002 lines", () => {
  const netLine =
    '2026-12-22T03:48:53.391Z OCSF-JSON {"class_uid":4001,"activity_name":"Refuse","action":"Denied","disposition":"Blocked","severity_id":2,"dst_endpoint":{"domain":"api.github.com","port":443},"firewall_rule":{"type":"opa"}}';
  const netEv = parseOcsfJsonLine(netLine, "ztf-builder");
  assert.ok(netEv);
  assert.equal(netEv.class_uid, 4001);
  assert.equal(netEv.decision, "DENIED");
  assert.equal(netEv.sandbox, "ztf-builder");
  assert.match(netEv.summary, /api\.github\.com:443/);

  const httpLine =
    '2026-12-22T03:49:00.000Z OCSF-JSON {"class_uid":4002,"activity_name":"HTTP","action":"Allowed","disposition":"Allowed","severity_id":1,"http_request":{"http_method":"GET","url":"https://api.github.com/zen"},"policy":{"engine":"l7"}}';
  const httpEv = parseOcsfJsonLine(httpLine, "ztf-triager");
  assert.ok(httpEv);
  assert.equal(httpEv.class_uid, 4002);
  assert.equal(httpEv.decision, "ALLOWED");
  assert.match(httpEv.summary, /GET https:\/\/api\.github\.com\/zen/);

  assert.equal(parseOcsfJsonLine("plain text log line", "ztf-builder"), null);
});

test("dashboard server exposes 5-agent policies, state, and run trigger validation", async () => {
  const handle = await createDashboardServer({
    ztfRoot: ZTF_ROOT,
    host: "127.0.0.1",
    port: 0,
    enableCollector: false,
  });
  try {
    const htmlRes = await httpRequestDirect(`${handle.url}/`);
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.body, /5-Agent On-Demand/);

    const stateRes = await httpRequestDirect(`${handle.url}/api/state`);
    assert.equal(stateRes.status, 200);
    const stateJson = JSON.parse(stateRes.body) as { events: unknown[] };
    assert.ok(Array.isArray(stateJson.events));

    const polRes = await httpRequestDirect(`${handle.url}/api/policies`);
    assert.equal(polRes.status, 200);
    const polJson = JSON.parse(polRes.body) as Record<string, string>;
    for (const role of ["coordinator", "triager", "builder", "verifier", "gatekeeper"]) {
      assert.ok(`${role}.policy.yaml` in polJson, `Missing ${role}.policy.yaml`);
      assert.ok(`${role}.boundary.yaml` in polJson, `Missing ${role}.boundary.yaml`);
    }

    const badTrigger = await httpRequestDirect(`${handle.url}/api/runs/trigger`, "POST", JSON.stringify({}));
    assert.equal(badTrigger.status, 400);
  } finally {
    await handle.close();
  }
});
