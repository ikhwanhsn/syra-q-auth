/**
 * The hero figure: the registry's key tree, 32 leaves and one root, inside a shell of dots. A
 * registered key's signal climbs its path to the root. A forged one breaks on the shell.
 * Illustration only.
 */
type P = [number, number, number];
interface Forged { from: P; to: P; t: number; speed: number }
interface Spark { p: P; v: P; life: number }

const LEVELS = 5;
const OWNER_LEAVES = [0, 1, 2]; // the registry's default set: ML-DSA, Falcon, SLH-DSA
const SHELL = 2000;

const unit = ([x, y, z]: P): P => {
  const n = Math.hypot(x, y, z) || 1;
  return [x / n, y / n, z / n];
};
const mix = (a: P, b: P, t: number): P => [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t];
const scale = (a: P, k: number): P => [a[0] * k, a[1] * k, a[2] * k];

const shell: P[] = Array.from({ length: SHELL }, (_, i) => {
  const y = 1 - (2 * (i + 0.5)) / SHELL;
  const r = Math.sqrt(1 - y * y);
  const a = i * Math.PI * (3 - Math.sqrt(5));
  return [Math.cos(a) * r, y, Math.sin(a) * r];
});

/** Level 0 is the 32 leaves, level 5 the root in the middle. */
const node = (level: number, i: number): P => {
  const count = 2 ** (LEVELS - level);
  const a = ((i + 0.5) / count) * Math.PI * 2;
  const r = level === LEVELS ? 0 : 0.8 * (1 - level / LEVELS) ** 0.85;
  return [Math.cos(a) * r, level * 0.035 - 0.05, Math.sin(a) * r];
};

export function startFigure(canvas: HTMLCanvasElement) {
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  const dark = matchMedia("(prefers-color-scheme: dark)");
  const heat = new Float32Array(SHELL);
  let colors = { dot: "", flare: "", good: "" };
  let forged: Forged[] = [];
  let sparks: Spark[] = [];
  let climb = 0;
  let leaf = 0;
  let glow = 0;
  let last = 0;
  let frame = 0;
  let visible = true;

  const readColors = () => {
    const s = getComputedStyle(document.documentElement);
    colors = { dot: s.getPropertyValue("--text"), flare: s.getPropertyValue("--flare"), good: s.getPropertyValue("--right") };
  };

  const attack = (): Forged => {
    const a = Math.random() * Math.PI * 2;
    const to = unit([Math.cos(a), (Math.random() - 0.5) * 1.3, Math.sin(a)]);
    return { from: scale(unit([to[0] + 0.4, to[1] + (Math.random() - 0.5) * 0.9, to[2] - 0.3]), 1.75), to, t: 0, speed: 0.45 + Math.random() * 0.3 };
  };

  function draw(now: number) {
    const dt = Math.min(0.05, (now - last) / 1000 || 0);
    last = now;
    const ratio = Math.min(2, devicePixelRatio);
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    if (canvas.width !== Math.round(w * ratio) || canvas.height !== Math.round(h * ratio)) {
      canvas.width = Math.round(w * ratio);
      canvas.height = Math.round(h * ratio);
    }
    ctx!.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx!.clearRect(0, 0, w, h);

    const spin = now / 9000;
    const R = Math.min(w, h) * 0.41;
    const [c, s] = [Math.cos(spin), Math.sin(spin)];
    const [ct, st] = [Math.cos(0.5), Math.sin(0.5)];
    const square = (p: P, size: number, color: string, alpha: number) => {
      const x = p[0] * c - p[2] * s;
      const z0 = p[0] * s + p[2] * c;
      const y = p[1] * ct - z0 * st;
      const z = p[1] * st + z0 * ct;
      const k = 1 / (1 - z * 0.22);
      const d = size * k;
      ctx!.globalAlpha = Math.max(0, Math.min(1, alpha * (0.6 + z * 0.4)));
      ctx!.fillStyle = color;
      ctx!.fillRect(w / 2 + x * R * k - d / 2, h / 2 + y * R * k - d / 2, d, d);
    };
    const line = (a: P, b: P, dots: number, size: number, color: string, alpha: number) => {
      for (let i = 0; i <= dots; i++) square(mix(a, b, i / dots), size, color, alpha);
    };

    // Shell. A hit heats the dots around it and pushes them out.
    for (let i = 0; i < SHELL; i++) {
      const hot = heat[i]!;
      heat[i] = Math.max(0, hot - dt * 0.5);
      const p = shell[i]!;
      square(hot ? scale(p, 1 + hot * 0.12) : p, 2 + hot * 2, hot > 0.06 ? colors.flare : colors.dot, 0.42 + hot);
    }

    // Tree, then the owner's path with its signal.
    for (let level = 0; level < LEVELS; level++) {
      for (let i = 0; i < 2 ** (LEVELS - level); i++) {
        const from = node(level, i);
        line(from, node(level + 1, i >> 1), 7 + level * 2, 1.6, colors.dot, 0.6);
        square(from, level ? 3 : 4, colors.dot, 0.95);
      }
    }
    climb += dt * 1.5;
    if (climb > LEVELS + 1.4) {
      climb = 0;
      leaf = (leaf + 1) % OWNER_LEAVES.length;
    }
    for (const l of OWNER_LEAVES) square(node(0, l), 7, colors.good, 1);
    for (let level = 0; level < LEVELS && level < climb; level++) {
      const a = node(level, OWNER_LEAVES[leaf]! >> level);
      const t = Math.min(1, climb - level);
      const head = mix(a, node(level + 1, OWNER_LEAVES[leaf]! >> (level + 1)), t);
      line(a, head, 14, 2.6, colors.good, 1);
      if (t < 1) square(head, 7, colors.good, 1);
    }
    glow = climb > LEVELS ? 1 : Math.max(0, glow - dt * 1.2);
    square([0, node(LEVELS, 0)[1], 0], 11 + glow * 7, glow > 0.05 ? colors.good : colors.dot, 1);

    // Forged signatures.
    if (forged.length < 3 && Math.random() < dt * 1.8) forged.push(attack());
    forged = forged.filter((f) => {
      f.t += dt * f.speed;
      for (let i = 0; i < 16; i++) square(mix(f.from, f.to, Math.max(0, f.t - i * 0.016)), 4.5 - i * 0.2, colors.flare, 1 - i / 16);
      if (f.t < 1) return true;
      for (let i = 0; i < SHELL; i++) {
        const p = shell[i]!;
        const near = p[0] * f.to[0] + p[1] * f.to[1] + p[2] * f.to[2];
        if (near > 0.86) heat[i] = Math.max(heat[i]!, (near - 0.86) * 7);
      }
      for (let i = 0; i < 34; i++) {
        const v = unit([f.to[0] + Math.random() - 0.5, f.to[1] + Math.random() - 0.5, f.to[2] + Math.random() - 0.5]);
        sparks.push({ p: f.to, v: scale(v, 0.25 + Math.random() * 0.5), life: 1 });
      }
      return false;
    });
    sparks = sparks.filter((k) => {
      k.life -= dt * 1.1;
      k.p = [k.p[0] + k.v[0] * dt, k.p[1] + k.v[1] * dt, k.p[2] + k.v[2] * dt];
      square(k.p, 3.4, colors.flare, k.life);
      return k.life > 0;
    });
    ctx!.globalAlpha = 1;
  }

  const loop = (now: number) => {
    draw(now);
    if (visible && !still.matches) frame = requestAnimationFrame(loop);
  };

  const restart = () => {
    cancelAnimationFrame(frame);
    readColors();
    last = performance.now();
    if (visible) frame = requestAnimationFrame(loop);
  };
  new IntersectionObserver(([e]) => {
    visible = e!.isIntersecting;
    restart();
  }).observe(canvas);
  new ResizeObserver(() => still.matches && restart()).observe(canvas);
  still.addEventListener("change", restart);
  dark.addEventListener("change", restart);
  readColors();
  // Two seconds at once, so the first frame, or the only one without motion, shows the whole story.
  for (let i = 40; i > 0; i--) draw(performance.now() - i * 50);
  restart();
}
