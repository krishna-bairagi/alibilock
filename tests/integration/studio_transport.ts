import http from "node:http";
import { Socket } from "node:net";
import { PassThrough } from "node:stream";
import type { AlibiStudioServer } from "@alibilock/daemon";

type Options = { method?: string; headers?: Record<string, string>; body?: string };

// Dispatch the same HTTP requests through the server's actual request listener
// in environments that forbid opening even a loopback socket.
export function inProcessRequest(server: AlibiStudioServer, path: string, options: Options = {}) {
  const socket = new PassThrough() as unknown as Socket;
  const req = new http.IncomingMessage(new Socket());
  req.method = options.method ?? "GET";
  req.url = path;
  req.headers = { host: "127.0.0.1", ...options.headers };
  const res = new http.ServerResponse(req);
  res.assignSocket(socket);
  const chunks: Buffer[] = [];
  socket.on("data", (chunk) => chunks.push(chunk));
  const finished = new Promise<Response>((resolve, reject) => {
    res.on("error", reject);
    res.on("finish", () => {
      const raw = Buffer.concat(chunks);
      const body = raw.subarray(raw.indexOf("\r\n\r\n") + 4);
      resolve(new Response(body, { status: res.statusCode }));
    });
  });
  server["server"].emit("request", req, res);
  if (options.body) req.push(Buffer.from(options.body));
  req.push(null);
  return { finished, res, chunks };
}

export async function studioClient(server: AlibiStudioServer) {
  try {
    await server.start();
  } catch (err) {
    const failure = err as NodeJS.ErrnoException;
    if (failure.code !== "EPERM" || failure.syscall !== "listen") throw err;
    console.warn("Loopback listen denied (EPERM). Exercising Studio HTTP routes in process.");
    return (path: string, options?: Options) => inProcessRequest(server, path, options).finished;
  }
  return (path: string, options?: Options) => fetch(server.url + path, options);
}
