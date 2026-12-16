export const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

export const el = (name: string, text = "", className = "") => {
  const e = document.createElement(name);
  e.textContent = text;
  e.className = className;
  return e;
};

/** Lets the browser draw before work that blocks this thread, such as SLH-DSA. */
export const paint = () => new Promise((r) => setTimeout(r, 40));
