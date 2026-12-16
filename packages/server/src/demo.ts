import { type Attempt, createQAuthEngine, json, type QAuthOptions } from "./engine.ts";

/** Same tiers as Syra's holder pricing. The balances are mock data, no chain is read. */
const TIERS = [
  { tier: "whale", min: 10_000_000, discount: 0.3 },
  { tier: "gold", min: 1_000_000, discount: 0.2 },
  { tier: "silver", min: 100_000, discount: 0.1 },
  { tier: "bronze", min: 10_000, discount: 0.05 },
];
const LIST_PRICE_USD = 0.01;

export interface DemoOptions extends Omit<QAuthOptions, "onAttempt" | "allowSimulation"> {
  /** Mock $SYRA balance by wallet. */
  mockBalances?: Map<string, number>;
}

/**
 * The demo server: the real engine plus mock routes to call. It honours the simulation header and
 * publishes reasons for refusals, so it must not face the public as a production service. The web
 * console runs this same function inside the tab.
 */
export function createDemo(options: DemoOptions): (request: Request) => Promise<Response> {
  const attempts: Attempt[] = [];
  const balances = options.mockBalances ?? new Map<string, number>();
  const qauth = createQAuthEngine({
    ...options,
    allowSimulation: true,
    onAttempt(a) {
      attempts.unshift(a);
      attempts.length = Math.min(attempts.length, 100);
    },
  });

  const quote = (wallet: string) => {
    const t = TIERS.find((x) => (balances.get(wallet) ?? 0) >= x.min);
    return {
      simulation: "mock balance and price, no payment is made",
      wallet,
      tier: t?.tier ?? null,
      listPriceUsd: LIST_PRICE_USD,
      priceUsd: Number((LIST_PRICE_USD * (1 - (t?.discount ?? 0))).toFixed(6)),
    };
  };

  return async (request) => {
    const answered = await qauth.handle(request);
    if (answered) return answered;
    const { pathname } = new URL(request.url);
    if (request.method === "GET") {
      if (pathname === "/demo/attempts") return json(200, attempts);
      if (pathname === "/demo/legacy-quote" || pathname === "/demo/hybrid-quote") {
        const auth = qauth.authenticate(request.headers, { pq: pathname === "/demo/hybrid-quote" });
        return auth instanceof Response ? auth : json(200, quote(auth.wallet));
      }
    }
    if (request.method === "POST" && pathname === "/demo/mock-balance") {
      const { wallet, balance } = ((await request.json().catch(() => null)) ?? {}) as { wallet?: unknown; balance?: unknown };
      if (typeof wallet !== "string" || wallet.length > 44 || !Number.isFinite(balance) || balances.size >= 10_000) {
        return json(400, { error: "bad_request" });
      }
      balances.set(wallet, balance as number);
      return json(200, { simulation: "mock balance", wallet, balance });
    }
    return json(404, { error: "not_found" });
  };
}
