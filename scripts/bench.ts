/** Measures sizes and times on this machine. Writes bench/results.json and prints a Markdown table. */
import { writeFileSync } from "node:fs";
import { arch, cpus, platform } from "node:os";
import { randomBytes } from "node:crypto";
import {
  buildSessionRequest, deriveCommitment, ML_DSA_44, parseSessionRequest, SCHEMES, toHex, verifySession,
} from "@syra-q-auth/core";

const aud = "api.syraa.fun";
const random = (n: number) => new Uint8Array(randomBytes(n));

/** Every run gets its own input from `prepare`, made outside the timed part, so nothing is reused. */
const median = <T>(runs: number, prepare: () => T, timed: (input: T) => unknown): number => {
  const inputs = Array.from({ length: runs + 10 }, prepare);
  const t = inputs.map((input) => {
    const start = performance.now();
    timed(input);
    return performance.now() - start;
  });
  return Number(t.slice(10).sort((x, y) => x - y)[Math.floor(runs / 2)]!.toFixed(2)); // the first 10 warm up
};

const must = (ok: boolean) => {
  if (!ok) throw new Error("a benchmark input does not verify");
};

const schemes = [...SCHEMES.values()].map((s) => {
  const runs = s.id === ML_DSA_44 ? 300 : 15;
  const signed = () => {
    const pair = s.keygen(random(s.seedLength));
    const message = random(32);
    return { pair, message, signature: s.sign(message, pair.secretKey) };
  };
  const requested = () => {
    const keypair = random(32);
    const commitment = deriveCommitment(keypair);
    const request = buildSessionRequest({
      keypair, commitment, nonce: toHex(random(32)), issuedAt: new Date().toISOString(), aud, schemeId: s.id,
    });
    return { root: commitment.root, request };
  };
  const one = signed();
  return {
    name: s.name,
    publicKeyBytes: one.pair.publicKey.length,
    signatureBytes: one.signature.length,
    proofBytes: 5 * 32,
    requestBytes: Buffer.byteLength(JSON.stringify(requested().request)),
    keygenMs: median(runs, () => random(s.seedLength), (seed) => s.keygen(seed)),
    signMs: median(runs, signed, (x) => s.sign(x.message, x.pair.secretKey)),
    verifyMs: median(runs, signed, (x) => must(s.verify(x.signature, x.message, x.pair.publicKey))),
    serverCheckMs: median(Math.min(runs, 50), requested, (x) =>
      must(verifySession(parseSessionRequest(x.request), x.root, aud).ed),
    ),
    runs,
  };
});

const results = {
  measuredAt: new Date().toISOString(),
  machine: `${cpus()[0]?.model ?? "unknown CPU"}, ${platform()} ${arch()}, Node ${process.version}`,
  method: "median after warm-up, new key and message for every run, pure JavaScript (@noble/post-quantum 0.8.0), single thread",
  schemes,
};
writeFileSync(new URL("../bench/results.json", import.meta.url), `${JSON.stringify(results, null, 2)}\n`);

const rows: [string, (s: (typeof schemes)[number]) => string][] = [
  ["Public key", (s) => `${s.publicKeyBytes} B`],
  ["Signature", (s) => `${s.signatureBytes} B`],
  ["Merkle proof", (s) => `${s.proofBytes} B`],
  ["Session request (JSON)", (s) => `${s.requestBytes} B`],
  ["Key generation", (s) => `${s.keygenMs} ms`],
  ["Sign", (s) => `${s.signMs} ms`],
  ["Verify", (s) => `${s.verifyMs} ms`],
  ["Full server check (proof, PQ, Ed25519)", (s) => `${s.serverCheckMs} ms`],
];
console.log(`| | ${schemes.map((s) => s.name).join(" | ")} |\n|---|${schemes.map(() => "---:|").join("")}`);
for (const [label, f] of rows) console.log(`| ${label} | ${schemes.map(f).join(" | ")} |`);
console.log(`\n${results.machine}. ${results.method}.`);
