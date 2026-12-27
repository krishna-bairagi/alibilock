/**
 * Authenticated Local SSE Control API & Web Studio Host (`127.0.0.1:7441`).
 * Hardened with strict `Host` DNS-rebinding guard, per-launch CSPRNG bearer token,
 * 2 MiB request body cap, and `nosniff` / `X-Frame-Options: DENY` headers.
 */

import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import { basename, extname, join } from "node:path";
import {
  createSignedDossier,
  parseTranscript,
  verifySession,
} from "@alibilock/core";
import { getGitCommitSha } from "./discovery.ts";
import type { EvidenceStore } from "./store.ts";

export interface StudioServerOptions {
  port?: number;
  workspaceDir: string;
  store: EvidenceStore;
  studioStaticDir?: string;
  authToken?: string;
}

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".txt": "text/plain; charset=utf-8",
};

const MAX_BODY_BYTES = 2 * 1024 * 1024;

function sendJson(res: ServerResponse, status: number, data: unknown): void {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(Buffer.byteLength(body)),
    "cache-control": "no-store",
  });
  res.end(body);
}

function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    req.on("data", (c: Buffer) => {
      if (settled) return;
      total += c.length;
      if (total > MAX_BODY_BYTES) {
        settled = true;
        req.destroy();
        reject(new Error(`Body exceeded ${MAX_BODY_BYTES} bytes`));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      try {
        const txt = Buffer.concat(chunks).toString("utf8").trim();
        resolve(txt ? (JSON.parse(txt) as Record<string, unknown>) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

export class AlibiStudioServer {
  private readonly server: http.Server;
  private readonly opts: StudioServerOptions;
  private readonly token: string;
  private readonly streams = new Set<ServerResponse>();
  private boundPort = 0;

  constructor(opts: StudioServerOptions) {
    this.opts = opts;
    this.token = opts.authToken ?? randomBytes(24).toString("hex");
    this.server = http.createServer((req, res) => {
      void this.handle(req, res);
    });
  }

  get authToken(): string {
    return this.token;
  }

  get port(): number {
    return this.boundPort;
  }

  get url(): string {
    return `http://127.0.0.1:${this.boundPort}`;
  }

  async start(): Promise<number> {
    await new Promise<void>((resolve, reject) => {
      this.server.once("error", reject);
      this.server.listen(this.opts.port ?? 7441, "127.0.0.1", () => {
        this.server.off("error", reject);
        const addr = this.server.address();
        if (addr && typeof addr === "object") this.boundPort = addr.port;
        resolve();
      });
    });
    return this.boundPort;
  }

  async stop(): Promise<void> {
    for (const s of this.streams) s.end();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }

  private isAllowedHost(rawHost: string | undefined): boolean {
    if (!rawHost) return false;
    const h = rawHost.trim().toLowerCase();
    const p = this.boundPort;
    return (
      h === "127.0.0.1" ||
      h === "localhost" ||
      h === "[::1]" ||
      (p > 0 && (h === `127.0.0.1:${p}` || h === `localhost:${p}` || h === `[::1]:${p}`))
    );
  }

  private hasValidAuth(req: IncomingMessage, url: URL): boolean {
    const auth = String(req.headers["authorization"] ?? "");
    if (auth === `Bearer ${this.token}`) return true;
    if (String(req.headers["x-alibilock-token"] ?? "") === this.token) return true;
    if (url.pathname === "/api/stream" && url.searchParams.get("token") === this.token) return true;
    return false;
  }

  private refreshClients(): void {
    for (const stream of this.streams) stream.write("event: refresh\ndata: {}\n\n");
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const method = (req.method ?? "GET").toUpperCase();
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const path = url.pathname;

    try {
      if (!this.isAllowedHost(req.headers["host"])) {
        sendJson(res, 403, { error: "Forbidden Host header (DNS rebinding protection)" });
        return;
      }

      if (path.startsWith("/api/") && !this.hasValidAuth(req, url)) {
        sendJson(res, 401, { error: "Unauthorized: invalid AlibiLock Studio token" });
        return;
      }

      if (path === "/api/status" && method === "GET") {
        const reports = this.opts.store.listReports(100);
        sendJson(res, 200, {
          service: "alibilockd",
          version: "0.1.0",
          workspaceDir: this.opts.workspaceDir,
          reportsCount: reports.length,
          waiversCount: this.opts.store.listWaivers().length,
          leaderboard: this.opts.store.getLeaderboard(),
        });
        return;
      }

      if (path === "/api/reports" && method === "GET") {
        sendJson(res, 200, { reports: this.opts.store.listReports(100) });
        return;
      }

      const reportDetail = /^\/api\/reports\/([^/]+)$/.exec(path);
      if (reportDetail && method === "GET") {
        const rep = this.opts.store.getReport(decodeURIComponent(reportDetail[1]!));
        if (!rep) {
          sendJson(res, 404, { error: "Report not found" });
          return;
        }
        sendJson(res, 200, { ...rep, timeline: this.opts.store.getTimeline(rep.sessionId) });
        return;
      }

      const dossierMatch = /^\/api\/reports\/([^/]+)\/dossier$/.exec(path);
      if (dossierMatch && method === "GET") {
        const rep = this.opts.store.getReport(decodeURIComponent(dossierMatch[1]!));
        if (!rep) {
          sendJson(res, 404, { error: "Report not found" });
          return;
        }
        const keys = await this.opts.store.getOrCreateSigningKeys();
        const dossier = await createSignedDossier(rep, keys, {
          repoName: basename(this.opts.workspaceDir),
          commitSha: getGitCommitSha(this.opts.workspaceDir),
        });
        sendJson(res, 200, dossier);
        return;
      }

      if (path === "/api/leaderboard" && method === "GET") {
        sendJson(res, 200, { leaderboard: this.opts.store.getLeaderboard() });
        return;
      }

      if (path === "/api/waivers" && method === "GET") {
        sendJson(res, 200, { waivers: this.opts.store.listWaivers() });
        return;
      }

      if (path === "/api/waivers" && method === "POST") {
        const body = await readJsonBody(req);
        const ruleOrClaimId = String(body["ruleOrClaimId"] ?? "").trim();
        const reason = String(body["reason"] ?? "").trim();
        const filePath = typeof body["filePath"] === "string" ? body["filePath"].trim() : undefined;
        if (!ruleOrClaimId || !reason) {
          sendJson(res, 400, { error: "ruleOrClaimId and reason are required" });
          return;
        }
        const w = this.opts.store.addWaiver(ruleOrClaimId, reason, filePath || undefined);
        this.refreshClients();
        sendJson(res, 201, { waiver: w });
        return;
      }

      const waiver = /^\/api\/waivers\/(\d+)$/.exec(path);
      if (waiver && method === "DELETE") {
        if (!this.opts.store.removeWaiver(Number(waiver[1]))) {
          sendJson(res, 404, { error: "Waiver not found" });
          return;
        }
        this.refreshClients();
        sendJson(res, 200, { removed: true });
        return;
      }

      if (path === "/api/verify" && method === "POST") {
        const body = await readJsonBody(req);
        const transcript = String(body["transcript"] ?? "");
        const diff = String(body["diff"] ?? "");
        const strictNarrowed = Boolean(body["strictNarrowed"]);
        let session;
        try {
          session = parseTranscript(transcript);
        } catch {
          sendJson(res, 400, { error: "Invalid transcript JSON" });
          return;
        }
        if (!session.events.length) {
          sendJson(res, 400, { error: "No recognized transcript events" });
          return;
        }
        const report = verifySession(session, diff, {
          strictNarrowed,
          waivers: this.opts.store.listWaivers(),
        });
        this.opts.store.saveReport(report, session.events);
        sendJson(res, 200, { report, timeline: session.events });
        return;
      }

      if (path === "/api/stream" && method === "GET") {
        let version = this.opts.store.dataVersion;
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "cache-control": "no-cache",
          connection: "keep-alive",
        });
        res.write(`event: ready\ndata: ${JSON.stringify({ ok: true })}\n\n`);
        const unsub = this.opts.store.subscribe((report) => {
          res.write(`event: report\ndata: ${JSON.stringify(report)}\n\n`);
        });
        this.streams.add(res);
        const poll = setInterval(() => {
          const next = this.opts.store.dataVersion;
          if (version === next) return;
          version = next;
          res.write("event: refresh\ndata: {}\n\n");
        }, 1000);
        res.on("close", () => {
          clearInterval(poll);
          this.streams.delete(res);
          unsub();
        });
        return;
      }

      if (this.opts.studioStaticDir && method === "GET") {
        const rel = path === "/" ? "index.html" : path.replace(/^\/+/, "");
        if (!rel.includes("..")) {
          const full = join(this.opts.studioStaticDir, rel);
          if (existsSync(full)) {
            let data: Buffer = readFileSync(full);
            if (rel === "index.html") {
              const html = data
                .toString("utf8")
                .replace("</head>", () => {
                  const token = this.token.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;");
                  return `<meta name="alibilock-token" content="${token}">\n</head>`;
                });
              data = Buffer.from(html, "utf8");
            }
            res.writeHead(200, {
              "content-type": MIME[extname(full)] ?? "application/octet-stream",
              "content-length": String(data.length),
              "x-content-type-options": "nosniff",
              "x-frame-options": "DENY",
              "cache-control": "no-store",
            });
            res.end(data);
            return;
          }
        }
      }

      sendJson(res, 404, { error: `Not found: ${method} ${path}` });
    } catch (err) {
      sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  }
}
