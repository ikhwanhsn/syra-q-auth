import type { AddressInfo } from "node:net";
import type { Server } from "node:http";
import { randomBytes } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import express from "express";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  buildEnrollRequest, buildLegacyRequest, buildSessionRequest, type Commitment, deriveCommitment, deriveKey, FN_DSA_R3_512, fromBase64,
  fromHex, getScheme, ML_DSA_44, sessionMessage, type SessionRequest, SLH_DSA_SHA2_128S, toBase58, toBase64, toHex,
} from "@syra-q-auth/core";
import { type Attempt, CHALLENGE_TTL_MS, createQAuth, SESSION_TTL_MS, SqliteStore, TokenIssuer } from "../src/index.ts";

const AUD = "app.example";
const SECRET = "test-only-session-secret-0123456789abcdef";
const SIM = { "x-qauth-sim": "ed_untrusted" };

interface Wallet {
  seed: Uint8Array;
  publicKey: Uint8Array;
  address: string;
  commitment: Commitment;
}
const makeWallet = (fill: number): Wallet => {
  const seed = new Uint8Array(32).fill(fill);
  const commitment = deriveCommitment(seed);
  return { seed, publicKey: commitment.wallet, address: toBase58(commitment.wallet), commitment };
};
const alice = makeWallet(1);
const bob = makeWallet(2);
const aliceNext = deriveCommitment(alice.seed, "0x0101=2,0x0301=1");

let clock = Date.parse("2026-12-14T00:00:00.000Z");
let attempts: Attempt[] = [];
let base = "";
let strictBase = "";
const servers: Server[] = [];
let store: SqliteStore;

const listen = async (allowSimulation: boolean) => {
  const q = createQAuth({
    store: {
      // Delegates, so that each test can swap in an empty database.
      putNonce: (...a) => store.putNonce(...a),
      consumeNonce: (...a) => store.consumeNonce(...a),
      getEnrollment: (...a) => store.getEnrollment(...a),
      putEnrollment: (...a) => store.putEnrollment(...a),
    },
    sessionSecret: SECRET, aud: AUD, allowSimulation, now: () => clock, onAttempt: (a) => attempts.push(a),
  });
  const app = express();
  app.use(q.router);
  app.get("/hybrid", q.requirePqSession(), (req, res) => void res.json(req.pqAuth));
  app.get("/any", q.requireAnySession(), (req, res) => void res.json(req.pqAuth));
  const server = app.listen(0, "127.0.0.1");
  servers.push(server);
  await new Promise((r) => server.once("listening", r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
};

beforeAll(async () => {
  base = await listen(true);
  strictBase = await listen(false);
});
afterAll(() => servers.forEach((s) => s.close()));
beforeEach(() => {
  store?.close();
  store = new SqliteStore(":memory:");
  attempts = [];
});

const issuedAt = () => new Date(clock).toISOString();
const post = async (path: string, body: unknown, headers: Record<string, string> = {}, at = base) => {
  const res = await fetch(at + path, {
    method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body),
  });
  return { status: res.status, body: (await res.json()) as any };
};
const get = async (path: string, headers: Record<string, string> = {}, at = base) => {
  const res = await fetch(at + path, { headers });
  return { status: res.status, body: (await res.json()) as any };
};
const challenge = async (w: Wallet): Promise<string> => (await get(`/pq/challenge?wallet=${w.address}`)).body.nonce;
const bearer = (token: string, extra = {}) => ({ authorization: `Bearer ${token}`, ...extra });

const enroll = async (w: Wallet, o: { commitment?: Commitment; replaces?: Commitment; headers?: Record<string, string> } = {}) =>
  post(
    "/pq/enroll",
    buildEnrollRequest({
      keypair: w.seed, commitment: o.commitment ?? w.commitment, nonce: await challenge(w), issuedAt: issuedAt(), aud: AUD,
      replaces: o.replaces && { keypair: w.seed, commitment: o.replaces },
    }),
    o.headers,
  );
const sessionBody = async (w: Wallet, o: Partial<Parameters<typeof buildSessionRequest>[0]> = {}) =>
  buildSessionRequest({
    keypair: w.seed, commitment: w.commitment, nonce: o.nonce ?? (await challenge(w)), issuedAt: issuedAt(), aud: AUD, ...o,
  });

/** Every refusal must look the same to the caller. Only the server's own log may tell them apart. */
const expectRefused = (r: { status: number; body: unknown }, reason: string) => {
  expect(r).toEqual({ status: 401, body: { error: "qauth_rejected" } });
  expect(attempts.at(-1)).toMatchObject({ accepted: false, reason });
};
const flipBase64 = (s: string, length: number) => {
  const b = fromBase64(s, length);
  b[10]! ^= 1;
  return toBase64(b);
};

describe("enrollment", () => {
  it("stores the first root signed by the wallet", async () => {
    const r = await enroll(alice);
    expect(r.status).toBe(200);
    expect((await get(`/pq/enrollment/${alice.address}`)).body).toMatchObject({
      root: toHex(alice.commitment.root), keySet: "0x0101=1,0x0201=1,0x0301=1", source: "server",
    });
  });

  it("refuses another wallet's signature, and a root changed after signing", async () => {
    const args = async () => ({ keypair: alice.seed, commitment: alice.commitment, nonce: await challenge(alice), issuedAt: issuedAt(), aud: AUD });
    const a = buildEnrollRequest(await args());
    expectRefused(await post("/pq/enroll", { ...a, edSig: toBase64(ed25519.sign(new Uint8Array(1), bob.seed)) }), "ed_signature");
    const b = buildEnrollRequest(await args());
    expectRefused(await post("/pq/enroll", { ...b, root: toHex(bob.commitment.root) }), "ed_signature");
  });

  it("never replaces a root on an Ed25519 signature alone", async () => {
    await enroll(alice);
    expectRefused(await enroll(alice, { commitment: aliceNext }), "already_enrolled");
  });

  it("replaces a root when the current root's ML-DSA key signs, and then refuses the old key", async () => {
    await enroll(alice);
    expect((await enroll(alice, { commitment: aliceNext, replaces: alice.commitment })).status).toBe(200);
    expectRefused(await post("/pq/session", await sessionBody(alice)), "proof");
    expect((await post("/pq/session", await sessionBody(alice, { commitment: aliceNext }))).status).toBe(200);
  });

  it("refuses a rotation proof moved to another root, or signed by a key outside the current root", async () => {
    await enroll(alice);
    const make = async (commitment: Commitment, replaces: Commitment) =>
      buildEnrollRequest({
        keypair: alice.seed, commitment, nonce: await challenge(alice), issuedAt: issuedAt(), aud: AUD,
        replaces: { keypair: alice.seed, commitment: replaces },
      });
    const signed = await make(aliceNext, alice.commitment);
    const other = await make(deriveCommitment(alice.seed, "0x0101=1"), alice.commitment);
    expectRefused(await post("/pq/enroll", { ...other, rotation: signed.rotation }), "rotation");
    expectRefused(await post("/pq/enroll", await make(alice.commitment, aliceNext)), "rotation");
  });

  it("lets only one of two concurrent first enrollments win", async () => {
    const [a, b] = await Promise.all([enroll(alice), enroll(alice, { commitment: aliceNext })]);
    expect([a.status, b.status].sort()).toEqual([200, 401]);
  });

  it("refuses the all-zero root", async () => {
    const r = buildEnrollRequest({ keypair: alice.seed, commitment: alice.commitment, nonce: await challenge(alice), issuedAt: issuedAt(), aud: AUD });
    expectRefused(await post("/pq/enroll", { ...r, root: "00".repeat(32) }), "malformed");
  });
});

describe("hybrid session", () => {
  beforeEach(async () => {
    await enroll(alice);
    await enroll(bob);
  });

  it.each([ML_DSA_44, FN_DSA_R3_512, SLH_DSA_SHA2_128S])("accepts scheme %i and opens the hybrid route", async (schemeId) => {
    const r = await post("/pq/session", await sessionBody(alice, { schemeId }));
    expect(r).toMatchObject({ status: 200, body: { pqVerified: true, edVerified: true, simulation: false } });
    expect(await get("/hybrid", bearer(r.body.token))).toMatchObject({
      status: 200, body: { wallet: alice.address, pqVerified: true, edVerified: true },
    });
  });

  it("refuses a replayed request", async () => {
    const body = await sessionBody(alice);
    expect((await post("/pq/session", body)).status).toBe(200);
    expectRefused(await post("/pq/session", body), "nonce");
  });

  it("accepts only one of many identical concurrent requests", async () => {
    const body = await sessionBody(alice);
    const all = await Promise.all(Array.from({ length: 8 }, () => post("/pq/session", body)));
    expect(all.filter((r) => r.status === 200)).toHaveLength(1);
  });

  it("refuses an expired challenge, and a stale or future issuedAt", async () => {
    const expired = await sessionBody(alice);
    clock += CHALLENGE_TTL_MS;
    expectRefused(await post("/pq/session", expired), "nonce");
    const minute = 60_000;
    for (const shift of [-3 * minute, 3 * minute]) {
      const at = new Date(clock + shift).toISOString();
      expectRefused(await post("/pq/session", await sessionBody(alice, { issuedAt: at })), "stale");
    }
  });

  it("refuses signatures made for another audience", async () => {
    expectRefused(await post("/pq/session", await sessionBody(alice, { aud: "evil.example" })), "pq_signature");
  });

  it("refuses a nonce issued to another wallet, or never issued", async () => {
    expectRefused(await post("/pq/session", await sessionBody(alice, { nonce: await challenge(bob) })), "nonce");
    expectRefused(await post("/pq/session", await sessionBody(alice, { nonce: randomBytes(32).toString("hex") })), "nonce");
  });

  it("refuses a proof for another wallet's root, the wrong key index and the wrong key set", async () => {
    const mallory = { ...(await sessionBody(bob)), wallet: alice.address, nonce: await challenge(alice) };
    expectRefused(await post("/pq/session", mallory), "proof");
    expectRefused(await post("/pq/session", { ...(await sessionBody(alice)), keyIndex: 1 }), "proof");
    expectRefused(await post("/pq/session", { ...(await sessionBody(alice)), keySet: "0x0101=1" }), "proof");
  });

  it("refuses when either signature alone is wrong", async () => {
    const a = await sessionBody(alice);
    expectRefused(await post("/pq/session", { ...a, sigPq: flipBase64(a.sigPq, 2420) }), "pq_signature");
    const b = await sessionBody(alice);
    expectRefused(await post("/pq/session", { ...b, sigEd: flipBase64(b.sigEd, 64) }), "ed_signature");
  });

  it("refuses a wallet that never enrolled", async () => {
    const carol = makeWallet(3);
    expectRefused(await post("/pq/session", await sessionBody(carol)), "not_enrolled");
  });

  it("refuses malformed bodies without a server error", async () => {
    const good = await sessionBody(alice);
    const bad: unknown[] = [
      {}, [], null, { ...good, scheme: "257" }, { ...good, scheme: 0x0201 }, { ...good, keyIndex: -1 }, { ...good, keyIndex: 0.5 },
      { ...good, pk: "AAAA" }, { ...good, pk: { length: 1752 } }, { ...good, proof: good.proof.slice(1) }, { ...good, proof: "x" },
      { ...good, sigPq: undefined }, { ...good, sigPq: "!".repeat(good.sigPq.length) }, { ...good, nonce: good.nonce.toUpperCase() + "g" },
      { ...good, issuedAt: "yesterday" }, { ...good, wallet: ["x"] }, { ...good, keySet: "__proto__" },
    ];
    for (const body of bad) {
      const r = await post("/pq/session", body);
      // Express itself answers a body that is not an object or array.
      expect(r.status, JSON.stringify(body)?.slice(0, 80)).toBeLessThan(500);
      expect(r.status).toBeGreaterThanOrEqual(400);
    }
  });
});

describe("tokens", () => {
  const issuer = new TokenIssuer(SECRET, AUD);
  const claims = { wallet: alice.address, pqVerified: true, edVerified: true, sim: false };

  it("expire after 15 minutes", async () => {
    const { token } = issuer.issue(claims, clock);
    expect(issuer.verify(token, clock + SESSION_TTL_MS - 1)).toMatchObject(claims);
    expect(issuer.verify(token, clock + SESSION_TTL_MS)).toBeNull();
  });

  it("refuse an edited claim, another secret and another audience", async () => {
    const { token } = issuer.issue({ ...claims, pqVerified: false }, clock);
    const [payload, mac] = token.split(".") as [string, string];
    const edited = Buffer.from(Buffer.from(payload, "base64url").toString().replace('"pqVerified":false', '"pqVerified":true')).toString("base64url");
    expect(edited).not.toBe(payload);
    expectRefused(await get("/hybrid", bearer(`${edited}.${mac}`)), "token");
    expect(new TokenIssuer(SECRET + "x", AUD).verify(token, clock)).toBeNull();
    expect(new TokenIssuer(SECRET, "other").verify(token, clock)).toBeNull();
    expectRefused(await get("/hybrid"), "token");
  });

  it("need an audience, so no server runs under someone else's name", () => {
    for (const aud of [undefined, ""]) {
      expect(() => createQAuth({ store, sessionSecret: SECRET, aud: aud as string })).toThrow(/aud is required/);
    }
  });

  it("need a long secret", () => {
    expect(() => new TokenIssuer("short", AUD)).toThrow(/at least 32 bytes/);
  });
});

describe("legacy sessions and the Ed25519-untrusted simulation", () => {
  const legacy = async (w: Wallet, headers: Record<string, string> = {}) =>
    post(
      "/legacy/session",
      buildLegacyRequest({
        wallet: w.publicKey, sign: (m) => ed25519.sign(m, w.seed), nonce: await challenge(w), issuedAt: issuedAt(), aud: AUD,
      }),
      headers,
    );
  beforeEach(() => enroll(alice));

  it("accepts a legacy session on the old route and refuses it on the hybrid route", async () => {
    const { body } = await legacy(alice);
    expect(body).toMatchObject({ pqVerified: false, edVerified: true });
    expect((await get("/any", bearer(body.token))).status).toBe(200);
    expectRefused(await get("/hybrid", bearer(body.token)), "pq_required");
  });

  it("gives Ed25519 no authority in the simulation, while PQ sessions keep working", async () => {
    const old = (await legacy(alice)).body.token;
    const pq = (await post("/pq/session", await sessionBody(alice))).body.token;
    expectRefused(await legacy(alice, SIM), "ed_untrusted");
    expectRefused(await get("/any", bearer(old, SIM)), "ed_untrusted");
    expectRefused(await enroll(bob, { headers: SIM }), "ed_untrusted");
    for (const route of ["/any", "/hybrid"]) {
      expect(await get(route, bearer(pq, SIM))).toMatchObject({ status: 200, body: { pqVerified: true, edVerified: false } });
    }
  });

  it("does not let a session from the simulation be used as a real one", async () => {
    const good = await sessionBody(alice);
    const r = await post("/pq/session", { ...good, sigEd: flipBase64(good.sigEd, 64) }, SIM);
    expect(r).toMatchObject({ status: 200, body: { pqVerified: true, edVerified: false, simulation: true } });
    expect((await get("/hybrid", bearer(r.body.token, SIM))).status).toBe(200);
    expectRefused(await get("/hybrid", bearer(r.body.token)), "sim_token");
    expectRefused(await get("/any", bearer(r.body.token)), "sim_token");
  });

  it("ignores the header when the server does not allow the simulation", async () => {
    const good = await sessionBody(alice);
    const body: SessionRequest = { ...good, sigEd: flipBase64(good.sigEd, 64) };
    expectRefused(await post("/pq/session", body, SIM, strictBase), "ed_signature");
  });

  it("still needs a valid PQ signature in the simulation", async () => {
    const good = await sessionBody(alice);
    expectRefused(await post("/pq/session", { ...good, sigPq: flipBase64(good.sigPq, 2420) }, SIM), "pq_signature");
  });

  it("does not accept a legacy signature as a session signature", async () => {
    const good = await sessionBody(alice);
    const l = buildLegacyRequest({ wallet: alice.publicKey, sign: (m) => ed25519.sign(m, alice.seed), nonce: good.nonce, issuedAt: good.issuedAt, aud: AUD });
    expectRefused(await post("/pq/session", { ...good, sigEd: l.sigEd }), "ed_signature");
  });
});

describe("logging", () => {
  it("reports attempts without secrets, signatures, nonces or tokens", async () => {
    await enroll(alice);
    const body = await sessionBody(alice);
    const { token } = (await post("/pq/session", body)).body;
    await get("/hybrid", bearer(token));
    const log = JSON.stringify(attempts);
    for (const s of [body.sigPq, body.sigEd, body.nonce, body.pk, token, toHex(alice.seed), toBase64(alice.seed)]) {
      expect(log).not.toContain(s.slice(0, 24));
    }
  });
});

it("binds the length of variable fields into the session message", () => {
  const key = deriveKey(alice.seed, ML_DSA_44, 0);
  const common = { wallet: alice.publicKey, nonce: fromHex("ab".repeat(32), 32), schemeId: ML_DSA_44, publicKey: key.publicKey };
  expect(getScheme(ML_DSA_44).name).toBe("ML-DSA-44");
  expect(sessionMessage({ ...common, aud: "a", issuedAt: "bc" })).not.toEqual(sessionMessage({ ...common, aud: "ab", issuedAt: "c" }));
});
