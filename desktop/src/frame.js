import { getCurrentWindow } from "@tauri-apps/api/window";

// Tauri handles edge resizing and double-clicking a drag region on Windows.
// Use close() so that the existing tray and exit protection handlers still run.
export function mountWindowFrame(header) {
  const frame = getCurrentWindow();
  const controls = document.createElement("div");
  controls.className = "window-controls";
  controls.setAttribute("role", "group");
  controls.setAttribute("aria-label", "Управление окном");
  controls.setAttribute("data-tauri-drag-region", "false");
  header.setAttribute("data-tauri-drag-region", "deep");
  header.querySelector(".topbar-actions").setAttribute("data-tauri-drag-region", "false");
  document.querySelector(".brand").setAttribute("data-tauri-drag-region", "deep");

  function addButton(action, label, path, run) {
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.window = action;
    button.title = label;
    button.setAttribute("aria-label", label);
    button.innerHTML = `<svg aria-hidden="true" viewBox="0 0 16 16"><path d="${path}"/></svg>`;
    button.addEventListener("click", run);
    controls.append(button);
    return button;
  }

  const square = "M3 3h10v10H3z";
  const restore = "M2.5 5.5h8v8h-8z M5.5 5.5v-3h8v8h-3";
  addButton("minimize", "Свернуть", "M2.5 8.5h11", () => frame.minimize());
  const maximize = addButton("maximize", "Развернуть", square, () => frame.toggleMaximize());
  addButton("close", "Закрыть", "M3 3l10 10M13 3L3 13", () => frame.close());
  header.append(controls);

  async function updateMaximize() {
    const full = await frame.isMaximized();
    const label = full ? "Восстановить" : "Развернуть";
    if (maximize.title === label) return;
    maximize.title = label;
    maximize.setAttribute("aria-label", label);
    maximize.querySelector("path").setAttribute("d", full ? restore : square);
  }
  window.addEventListener("resize", updateMaximize);
  updateMaximize();
}
