import { defineConfig } from "vitest/config";

// SLH-DSA in pure JavaScript is slow, so the timeouts are generous.
export default defineConfig({
  test: { include: ["packages/*/test/**/*.test.ts", "examples/**/*.test.ts"], testTimeout: 120_000, hookTimeout: 120_000 },
});
