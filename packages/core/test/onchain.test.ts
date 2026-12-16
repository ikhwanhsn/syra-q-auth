import { describe, expect, it } from "vitest";
import {
  decodeRegistryAccount, deriveUnlock, lockOf, passphraseSecret, REGISTRY_ACCOUNT_LENGTH, registryAddress, toBase58, toHex,
} from "../src/index.ts";

const fill = (n: number, length = 32) => new Uint8Array(length).fill(n);

/** Printed by the registry's Rust crates at commit 359cd0b for the same inputs. */
describe("agreement with the registry's Rust implementation", () => {
  it("derives the same update lock from a wallet seed", () => {
    const unlock = deriveUnlock(fill(7), fill(9, 16));
    expect(toHex(unlock)).toBe("7b6b7b67bf75fb023f190f4776f64b7393d49c00bea7db70b48173a31685641f");
    expect(toHex(lockOf(unlock))).toBe("8df65135d992a30ec623efbde50163f55c0e5aa25d997455ad98c6680f77325b");
  });

  it("derives the same update lock from a passphrase", () => {
    const secret = passphraseSecret("correct horse", fill(4));
    expect(toHex(lockOf(deriveUnlock(secret, fill(9, 16))))).toBe(
      "d49075b8e3fbbd4dd01e69ea5984eb9d423d24435a6a5c2c3f903668f458d142",
    );
  });

  it.each([
    [0, "7gBi2azaepQE2Fyj5NzebhkX29mAzsy6ZZvWmfovuCoB", 254],
    [1, "5qdGAoePvbtnTrQ2Ph9smTPBMeL1ErtEJSFPjgRgdMbd", 252],
    [2, "FhKJYwmEisuqSLn3KyGp1AtAERYd3hQhcJ7ZRrYw7CJ6", 255],
  ])("finds the same registry address for wallet %i", (wallet, address, bump) => {
    const found = registryAddress(fill(11), fill(wallet));
    expect([toBase58(found.address), found.bump]).toEqual([address, bump]);
  });
});

describe("registry account", () => {
  const program = fill(11);
  const wallet = fill(1);
  const account = () => {
    const a = new Uint8Array(REGISTRY_ACCOUNT_LENGTH).fill(5);
    a.set([1, registryAddress(program, wallet).bump]);
    a.set(wallet, 2);
    return a;
  };

  it("reads the root", () => {
    expect(decodeRegistryAccount(account(), program, wallet).root).toEqual(fill(5));
  });

  it("refuses another wallet, version, bump or length, and an empty root", () => {
    const at = (i: number, v: number) => {
      const a = account();
      a[i] = v;
      return a;
    };
    const noRoot = account();
    noRoot.fill(0, 34, 66);
    for (const bad of [at(0, 2), at(0, 0), at(1, 1), at(2, 9), account().slice(1), noRoot]) {
      expect(() => decodeRegistryAccount(bad, program, wallet)).toThrow();
    }
  });
});
