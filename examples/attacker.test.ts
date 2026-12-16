import { expect, it, vi } from "vitest";

it("the Q-Day simulation accepts and refuses exactly what it should", async () => {
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  await import("./attacker.ts");
  const lines = log.mock.calls.map((c) => String(c[0]));
  expect(lines.filter((l) => /^ {3}(ACCEPTED|REFUSED)/.test(l))).toHaveLength(10);
  expect(lines.filter((l) => l.includes("UNEXPECTED"))).toEqual([]);
  expect(error).not.toHaveBeenCalled();
  vi.restoreAllMocks();
});
