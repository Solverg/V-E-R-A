import { invoke } from "@tauri-apps/api/core";

// Measure only the outer panes. Process cards, tables and dialogs already sit
// on a pane and must never add an extra layer of desktop blur.
const surfaces = ".sidebar, .topbar, .metrics > .glass, .workspace-panel";

function bounds(element, scale) {
  const rect = element.getBoundingClientRect();
  const x = Math.round(Math.max(0, rect.left) * scale);
  const y = Math.round(Math.max(0, rect.top) * scale);
  const w = Math.round(Math.min(innerWidth, rect.right) * scale) - x;
  const h = Math.round(Math.min(innerHeight, rect.bottom) * scale) - y;
  if (w <= 0 || h <= 0) return null;
  const radius = parseFloat(getComputedStyle(element).borderTopLeftRadius) || 0;
  return [x, y, w, h, Math.min(Math.round(radius * scale), Math.floor(Math.min(w, h) / 2))];
}

export function mountDesktopGlass(view) {
  const root = document.documentElement;
  const reduced = matchMedia("(prefers-reduced-transparency: reduce), (forced-colors: active), (prefers-contrast: more)");
  root.setAttribute("data-desktop", "");
  let panes, last, frame, scaleQuery;

  async function update() {
    frame = 0;
    if (!innerWidth || !innerHeight) return;
    const panels = reduced.matches || document.hidden
      ? []
      : panes.map(element => bounds(element, devicePixelRatio)).filter(Boolean);
    const key = JSON.stringify(panels);
    if (key === last) return;
    last = key;
    // Until Windows confirms the backdrop, keep the panels readable.
    const active = await invoke("sync_panel_blur", { panels }).catch(() => false);
    if (key === last) root.toggleAttribute("data-blur", active === true);
  }

  function schedule() {
    if (!frame) frame = requestAnimationFrame(update);
  }

  const resize = new ResizeObserver(schedule);
  function observePanes() {
    resize.disconnect();
    panes = Array.from(document.querySelectorAll(surfaces));
    for (const pane of panes) resize.observe(pane);
    schedule();
  }

  // Moving between monitors can change physical bounds without a CSS resize.
  function watchScale() {
    scaleQuery?.removeEventListener("change", watchScale);
    scaleQuery = matchMedia(`(resolution: ${devicePixelRatio}dppx)`);
    scaleQuery.addEventListener("change", watchScale);
    schedule();
  }

  new MutationObserver(observePanes).observe(view, { childList: true });
  window.addEventListener("resize", schedule);
  window.addEventListener("focus", () => { last = undefined; schedule(); });
  document.addEventListener("visibilitychange", schedule);
  reduced.addEventListener("change", schedule);
  observePanes();
  watchScale();
}
