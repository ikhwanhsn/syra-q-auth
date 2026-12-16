import bench from "../../bench/results.json";
import { startDevnet } from "./devnet.ts";
import { $, el, paint } from "./dom.ts";
import { startFigure } from "./figure.ts";
import type { Outcome, Step } from "./scenario.ts";

// ── Q-Day simulation ────────────────────────────────────────────────────────

/** The rows before the first run. The scenario itself is loaded only when someone runs it. */
const PREVIEW: Pick<Step, "stage" | "actor" | "what">[] = [
  { stage: "Today", actor: "Owner", what: "signs in" },
  { stage: "Q-Day", actor: "Attacker", what: "signs in with a forged Ed25519 signature" },
  { stage: "Q-Day", actor: "Attacker", what: "tries to register their own keys over the owner's" },
  { stage: "The app stops trusting Ed25519", actor: "Owner", what: "signs in" },
  { stage: "The app stops trusting Ed25519", actor: "Attacker", what: "signs in with a forged Ed25519 signature" },
  { stage: "The limit", actor: "Attacker", what: "registers a wallet whose owner never did, before the app reacts" },
];
const body = document.querySelector<HTMLTableSectionElement>("#matrix tbody")!;

const REASONS: Record<string, string> = {
  proof: "key is not under the registered root",
  already_enrolled: "a forged signature cannot replace a root",
  ed_untrusted: "Ed25519 has no authority",
};

function rows(steps: Pick<Step, "stage" | "actor" | "what">[]) {
  let stage = "";
  body.replaceChildren();
  return steps.map((s) => {
    if (s.stage !== stage) {
      const head = el("tr", "", "stage");
      const th = el("th", (stage = s.stage)) as HTMLTableCellElement;
      th.colSpan = 3;
      th.scope = "colgroup";
      head.append(th);
      body.append(head);
    }
    const tr = el("tr");
    const what = el("td");
    what.append(el("b", s.actor), ` ${s.what}`);
    const cells = [el("td", "", "wait"), el("td", "", "wait")] as const;
    cells[0].dataset.name = "Today";
    cells[1].dataset.name = "Q-Auth";
    tr.append(what, ...cells);
    body.append(tr);
    return cells;
  });
}

/** Right means the owner gets in or the attacker does not. Returns whether it was. */
function show(cell: HTMLElement, actor: Step["actor"], o: Outcome): boolean {
  const right = o.accepted === (actor === "Owner");
  const text = actor === "Owner" ? (o.accepted ? "Signed in" : "Locked out") : o.accepted ? "Attacker gets in" : "Refused";
  cell.className = right ? "right" : "wrong";
  cell.replaceChildren(el("span", text), ...(o.accepted ? [] : [el("small", REASONS[o.reason] ?? o.reason.replaceAll("_", " "))]));
  return right;
}

const run = $<HTMLButtonElement>("run");
const progress = (done: number) => {
  $<HTMLProgressElement>("progress").value = done;
  $("count").textContent = `${String(done).padStart(2, "0")} / 06`;
};
$("run-hero").addEventListener("click", () => {
  $("q-day").scrollIntoView();
  run.click();
});
run.addEventListener("click", async () => {
  run.disabled = true;
  run.textContent = "Making a wallet…";
  await paint();
  try {
    const scenario = (await import("./scenario.ts")).createScenario();
    const cells = rows(scenario.steps);
    await scenario.prepare();
    run.textContent = "Running…";
    const wrong = { today: 0, qauth: 0 };
    progress(0);
    $("score").textContent = "running";
    for (const [i, s] of scenario.steps.entries()) {
      const [today, qauth] = cells[i]!;
      if (s.today) {
        if (!show(today, s.actor, await scenario.run(s.today))) wrong.today++;
      }
      else {
        today.className = "none";
        today.textContent = "Nothing registered";
      }
      if (!show(qauth, s.actor, await scenario.run(s.qauth)) && s.id !== "late") wrong.qauth++;
      progress(i + 1);
      await new Promise((r) => setTimeout(r, matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 450));
    }
    $("score").textContent = `wrong answers for a registered wallet: today ${wrong.today}, q-auth ${wrong.qauth}`;
    $("run-note").textContent =
      "The server code ran in this tab with a throwaway wallet, and each result is its real answer. No quantum computer is used. The last row is why wallets should register early.";
  } catch {
    $("run-note").textContent = "The simulation could not run in this browser. Reload the page and try again.";
  }
  run.disabled = false;
  run.textContent = "Run it again";
});
rows(PREVIEW);

startDevnet();
startFigure($<HTMLCanvasElement>("figure"));

// ── Benchmarks ──────────────────────────────────────────────────────────────

/** One locale for the whole page: in some locales "1,312 B" prints as "1.312 B". */
const bytes = (n: number) => `${n.toLocaleString("en-GB")} B`;
type Bench = (typeof bench.schemes)[number];
const lines: [string, (s: Bench) => string][] = [
  ["Public key", (s) => bytes(s.publicKeyBytes)],
  ["Signature", (s) => bytes(s.signatureBytes)],
  ["Sign-in request", (s) => bytes(s.requestBytes)],
  ["Client signs", (s) => `${s.signMs} ms`],
  ["Server checks everything", (s) => `${s.serverCheckMs} ms`],
];
const tr = (cells: string[], name: string) => {
  const r = el("tr");
  r.append(...cells.map((c) => el(name, c)));
  return r;
};
$("bench").replaceChildren(
  tr(["", ...bench.schemes.map((s) => s.name)], "th"),
  ...lines.map(([label, f]) => tr([label, ...bench.schemes.map(f)], "td")),
);
$("bench-note").textContent = `${bench.machine}. Pure JavaScript, one thread, median. Without the RPC call that reads the root.`;
