/** Express adapter: a router and two guards around the web-standard engine. */
import type { IncomingHttpHeaders } from "node:http";
import { type Request as ExpressRequest, type RequestHandler, type Response as ExpressResponse, Router } from "express";
import { createQAuthEngine, json, MAX_BODY_BYTES, type PqAuth, type QAuthOptions } from "./engine.ts";

declare global {
  namespace Express {
    interface Request {
      pqAuth?: PqAuth;
    }
  }
}

function toHeaders(from: IncomingHttpHeaders): Headers {
  const headers = new Headers();
  for (const [k, v] of Object.entries(from)) if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(", ") : v);
  return headers;
}

/** The raw body, or the JSON the host app's own parser already read. Null if it is too large. */
async function bodyText(req: ExpressRequest): Promise<string | null> {
  if (req.body !== undefined) return JSON.stringify(req.body);
  if (Number(req.headers["content-length"] ?? 0) > MAX_BODY_BYTES) return null;
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > MAX_BODY_BYTES) return null;
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function send(res: ExpressResponse, response: Response) {
  res.status(response.status);
  response.headers.forEach((v, k) => res.setHeader(k, v));
  res.send(await response.text());
}

/** Mounts any web-standard handler in Express. A null answer falls through to the next route. */
export const fromWeb =
  (handle: (request: Request) => Promise<Response | null>, owns: (path: string) => boolean): RequestHandler =>
  async (req, res, next) => {
    // Leave other routes' bodies unread.
    if (!owns(req.path)) return next();
    const post = req.method !== "GET" && req.method !== "HEAD";
    const body = post ? await bodyText(req) : undefined;
    if (body === null) return send(res, json(413, { error: "bad_request" }));
    const headers = toHeaders(req.headers);
    headers.delete("content-length");
    const response = await handle(new Request(new URL(req.url, "http://localhost"), { method: req.method, headers, body }));
    return response ? send(res, response) : next();
  };

export function createQAuth(options: QAuthOptions) {
  const engine = createQAuthEngine(options);
  const guard =
    (pq: boolean): RequestHandler =>
    async (req, res, next) => {
      const auth = engine.authenticate(toHeaders(req.headers), { pq });
      if (auth instanceof Response) return send(res, auth);
      req.pqAuth = auth;
      next();
    };
  const router = Router();
  router.use(fromWeb(engine.handle, (path) => /^\/(pq|legacy)\//.test(path)));
  return {
    router,
    /** Hybrid routes: only a session whose PQ signature was verified passes. */
    requirePqSession: () => guard(true),
    /** Routes that still accept Ed25519-only sessions. They fail in the simulation. */
    requireAnySession: () => guard(false),
  };
}

export type QAuth = ReturnType<typeof createQAuth>;
