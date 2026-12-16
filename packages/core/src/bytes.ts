import { sha256 } from "@noble/hashes/sha2.js";
import { base58, base64, hex } from "@scure/base";

export const H = (...parts: Uint8Array[]): Uint8Array => sha256(concat(...parts));

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export const ascii = (s: string): Uint8Array => {
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 0x7f) throw new Error("expected an ASCII string");
  }
  return new TextEncoder().encode(s);
};

/** `tag(s) = len(s):u8 || s`, the registry's domain-tag encoding. */
export function tag(s: string): Uint8Array {
  const b = ascii(s);
  if (b.length > 255) throw new Error("tag is longer than 255 bytes");
  return concat(Uint8Array.of(b.length), b);
}

export function u16le(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) throw new Error("expected a u16");
  return Uint8Array.of(n & 0xff, n >> 8);
}

/** For comparing public values and hashes. Runs in time independent of where they differ. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

export const toHex = (b: Uint8Array): string => hex.encode(b);
export const toBase64 = (b: Uint8Array): string => base64.encode(b);
export const toBase58 = (b: Uint8Array): string => base58.encode(b);

/** Strict lowercase hex of an exact byte length. */
export function fromHex(s: unknown, length: number): Uint8Array {
  if (typeof s !== "string" || s.length !== length * 2 || !/^[0-9a-f]*$/.test(s)) {
    throw new Error(`expected ${length} bytes of lowercase hex`);
  }
  return hex.decode(s);
}

/** Strict padded base64 of an exact byte length. The length is checked before decoding. */
export function fromBase64(s: unknown, length: number): Uint8Array {
  if (typeof s !== "string" || s.length !== 4 * Math.ceil(length / 3)) {
    throw new Error(`expected ${length} bytes of base64`);
  }
  const b = base64.decode(s);
  if (b.length !== length || base64.encode(b) !== s) throw new Error(`expected ${length} bytes of base64`);
  return b;
}

/** A Solana address: the base58 text of exactly 32 bytes. */
export function walletBytes(address: unknown): Uint8Array {
  if (typeof address !== "string" || address.length < 32 || address.length > 44) {
    throw new Error("expected a Solana address");
  }
  const b = base58.decode(address);
  if (b.length !== 32) throw new Error("expected a Solana address");
  return b;
}
