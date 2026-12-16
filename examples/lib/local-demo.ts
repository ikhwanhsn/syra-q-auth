import type { AddressInfo } from "node:net";
import { randomBytes } from "node:crypto";
import { createDemoApp, SqliteStore } from "@syra-q-auth/server";

export const DEMO_AUD = "app.example";

/** Runs the demo server inside this process, with an empty in-memory database and a random secret. */
export async function startLocalDemo() {
  const store = new SqliteStore(":memory:");
  const app = createDemoApp({ aud: DEMO_AUD, store, sessionSecret: randomBytes(32).toString("hex") });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  return {
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close() {
      server.close();
      server.closeAllConnections();
      store.close();
    },
  };
}

/** A new throwaway wallet. The seed never leaves this process. */
export const throwawaySeed = (): Uint8Array => new Uint8Array(randomBytes(32));

export const getJson = async (baseUrl: string, path: string, token?: string, headers: Record<string, string> = {}) => {
  const res = await fetch(new URL(path, baseUrl), {
    headers: { ...headers, ...(token ? { authorization: `Bearer ${token}` } : {}) },
  });
  return { status: res.status, body: (await res.json().catch(() => null)) as Record<string, unknown> | null };
};

/** A mock token balance on the demo server, so the holder-tier quote has something to show. */
export const setMockBalance = (baseUrl: string, wallet: string, balance: number) =>
  fetch(new URL("/demo/mock-balance", baseUrl), {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ wallet, balance }),
  });
