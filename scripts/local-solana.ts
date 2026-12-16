/**
 * Serves the in-process Solana VM over HTTP on localhost, so the web page can be tried without devnet:
 *   npm run local-solana
 * It prints the variables to start the web page with.
 */
import { createServer } from "node:http";
import { startLocalSolana } from "../examples/lib/local-solana.ts";

const chain = startLocalSolana();
const port = Number(process.env.PORT ?? 8731);
createServer(async (req, res) => {
  res.setHeader("access-control-allow-origin", "*");
  res.setHeader("access-control-allow-headers", "content-type");
  if (req.method !== "POST") return void res.end();
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const answer = await chain.fetch("", { body: Buffer.concat(chunks).toString("utf8") }).catch(() => Response.json({}, { status: 400 }));
  res.writeHead(answer.status, { "content-type": "application/json" }).end(await answer.text());
}).listen(port, "127.0.0.1", () =>
  console.log(`VITE_RPC_URL=http://127.0.0.1:${port} VITE_REGISTRY_PROGRAM=${chain.programId} npm run web`),
);
