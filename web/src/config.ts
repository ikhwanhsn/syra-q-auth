/**
 * The registry has no official program ID yet. This is our own devnet deployment of its unmodified
 * program, see docs/devnet.md. While `programId` is null the devnet part of the page is closed.
 * The environment variables point a local build at another RPC, such as `npm run local-solana`.
 */
const PROGRAM_ID: string | null = "Fv3m35DRm6NEU3QKWkKwQefF48fYJQzYJZbu27tPeurS";

export const DEVNET = {
  rpcUrl: import.meta.env.VITE_RPC_URL ?? "https://api.devnet.solana.com",
  programId: import.meta.env.VITE_REGISTRY_PROGRAM ?? PROGRAM_ID,
  exampleWallet: null as string | null,
};
