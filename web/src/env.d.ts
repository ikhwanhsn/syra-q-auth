interface ImportMetaEnv {
  readonly VITE_RPC_URL?: string;
  readonly VITE_REGISTRY_PROGRAM?: string;
}
interface ImportMeta {
  readonly env: ImportMetaEnv;
}
