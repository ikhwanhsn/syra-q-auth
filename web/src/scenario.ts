/**
 * SIMULATION. Plays Q-Day against the real server code, which runs in this tab, with a throwaway
 * wallet. Every result on the page is that server's answer.
 */
import { createLegacySession, createQAuthSession, enroll, prepareCommitment, QAuthError } from "@syra-q-auth/client";
import { deriveCommitment } from "@syra-q-auth/core";
import { createDemo, MemoryStore } from "@syra-q-auth/server/web";
import { forgeWithScalar, standInForRecoveredScalar } from "../../examples/lib/broken-curve.ts";
import { forgedEnrollment, forgedPqSession } from "../../examples/lib/forge.ts";

const AUD = "app.example";
const baseUrl = `https://${AUD}`;
const random = (n: number) => crypto.getRandomValues(new Uint8Array(n));

export interface Outcome {
  accepted: boolean;
  /** From the demo server's log. A production server never tells the caller. */
  reason: string;
  ms: number;
}
export interface Step {
  id: string;
  stage: string;
  actor: "Owner" | "Attacker";
  what: string;
  /** Null where today's login has nothing to compare. */
  today: (() => Promise<unknown>) | null;
  qauth: () => Promise<unknown>;
}

export function createScenario() {
  const demo = createDemo({ store: new MemoryStore(), aud: AUD, sessionSecret: Array.from(random(32), (b) => b.toString(16)).join("").padEnd(64, "0") });
  const tabFetch: typeof fetch = (url, init) => demo(new Request(url, init));
  const o = { baseUrl, aud: AUD, fetch: tabFetch };
  const sim = { ...o, headers: { "x-qauth-sim": "ed_untrusted" } };

  const seed = random(32);
  const commitment = prepareCommitment(seed);
  const victim = commitment.wallet;
  // All the attacker gets: the address and a stand-in for the scalar Shor's algorithm would recover.
  const scalar = standInForRecoveredScalar(seed);
  const forge = (m: Uint8Array) => forgeWithScalar(m, scalar, victim);
  const mallory = deriveCommitment(random(32), "0x0101=1");

  const lateSeed = random(32);
  const late = deriveCommitment(lateSeed, "0x0101=1").wallet;
  const lateScalar = standInForRecoveredScalar(lateSeed);

  const legacy = (with_: typeof o, sign = forge) => () => createLegacySession({ ...with_, wallet: victim, sign });
  const ownerLegacy = (with_: typeof o) => () =>
    import("@noble/curves/ed25519.js").then(({ ed25519 }) => legacy(with_, (m) => ed25519.sign(m, seed))());

  const steps: Step[] = [
    {
      id: "before", stage: "Today", actor: "Owner", what: "signs in",
      today: ownerLegacy(o), qauth: () => createQAuthSession({ ...o, keypair: seed, commitment }),
    },
    {
      id: "forge", stage: "Q-Day", actor: "Attacker", what: "signs in with a forged Ed25519 signature",
      today: legacy(o), qauth: () => forgedPqSession({ ...o, victim, forge, mallory }),
    },
    {
      id: "replace", stage: "Q-Day", actor: "Attacker", what: "tries to register their own keys over the owner's",
      today: null, qauth: () => forgedEnrollment({ ...o, victim, forge, mallory }),
    },
    {
      id: "owner-after", stage: "The app stops trusting Ed25519", actor: "Owner", what: "signs in",
      today: ownerLegacy(sim), qauth: () => createQAuthSession({ ...sim, keypair: seed, commitment }),
    },
    {
      id: "attacker-after", stage: "The app stops trusting Ed25519", actor: "Attacker", what: "signs in with a forged Ed25519 signature",
      today: legacy(sim), qauth: () => forgedPqSession({ ...sim, victim, forge, mallory }),
    },
    {
      id: "late", stage: "The limit", actor: "Attacker", what: "registers a wallet whose owner never did, before the app reacts",
      today: null,
      qauth: () => forgedEnrollment({ ...o, victim: late, forge: (m) => forgeWithScalar(m, lateScalar, late), mallory }),
    },
  ];

  async function run(action: () => Promise<unknown>): Promise<Outcome> {
    const start = performance.now();
    let accepted = true;
    try {
      await action();
    } catch (e) {
      if (!(e instanceof QAuthError)) throw e;
      accepted = false;
    }
    const ms = performance.now() - start;
    const [last] = (await (await tabFetch(`${baseUrl}/demo/attempts`)).json()) as { reason: string }[];
    return { accepted, reason: last?.reason ?? "", ms };
  }

  return { prepare: () => enroll({ ...o, keypair: seed, commitment }), steps, run };
}
