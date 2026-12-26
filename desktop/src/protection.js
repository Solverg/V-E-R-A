import "./protection.css";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import { backendRequest, isTauri } from "./api.js";

export const lockIcon = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true">
  <rect x="4.5" y="10" width="15" height="11" rx="3"/><path d="M7.5 10V7a4.5 4.5 0 0 1 9 0v3M12 14.5v2.3"/></svg>`;

const name = path => path.split(/[\\/]/).pop();
const key = path => path.toLowerCase();
const selectable = p => p.exe && /\.exe$/i.test(p.exe) && !p.is_vera_process &&
  !/^(explorer|msedgewebview2|taskmgr|dwm|svchost|winlogon|csrss|conhost|wininit|lsass|services|sihost|smss|consent|shellexperiencehost|startmenuexperiencehost|applicationframehost|runtimebroker|searchhost|credentialuibroker|systemsettings|logonui)\.exe$/i.test(name(p.exe));
const messages = {
  setup: ["Создать мастер-пароль", "Включить защиту", "Он понадобится для доступа к приложениям, изменения правил и выхода из V.E.R.A. Сохраните его в надёжном месте. Восстановления пароля нет."],
  change: ["Сменить мастер-пароль", "Сменить пароль", "Введите действующий пароль и дважды укажите новый."],
  add: ["Защитить приложение", "Добавить", "Открытые окна этого приложения будут скрыты, пока действует защита."],
  remove: ["Убрать из защиты", "Убрать", "Скрытые окна откроются. В дальнейшем пароль для этого приложения не потребуется."],
  unlock: ["Открыть приложение", "Разблокировать", "Разрешение действует для всех окон этого приложения, в том числе при повторном запуске."],
  restrict: ["Запретить запуск в Windows?", "Запретить запуск", "V.E.R.A. изменит разрешение на выполнение этого файла для вашей учётной записи. Запрет сохранится после выхода и перезагрузки. Закройте приложение заранее. Перед удалением V.E.R.A. снимите запрет."],
  launch: ["Запустить один раз?", "Запустить", "V.E.R.A. на время старта разрешит выполнение файла и сразу вернёт запрет. Таймер ниже действует только для окон. Программы с несколькими процессами могут работать некорректно."],
  release: ["Снять запрет запуска?", "Снять запрет", "Windows снова разрешит обычный запуск файла. Защита окон продолжит работать, пока открыта V.E.R.A."],
  forget: ["Убрать запись о запрете?", "Убрать запись", "Права файлов останутся без изменений. Если файл перемещён, запрет может действовать на старом файле. Верните его на место, чтобы снять запрет через V.E.R.A."],
  disable: ["Отключить защиту?", "Отключить", "Все скрытые окна откроются. Для выхода из V.E.R.A. по-прежнему потребуется пароль."],
  enable: ["Включить защиту", "Включить", "Окна всех приложений из списка будут скрыты до ввода пароля."],
  reset: ["Удалить мастер-пароль?", "Удалить пароль", "Список приложений будет очищен. Выход из V.E.R.A. станет доступен без пароля."],
  quit: ["Выйти из V.E.R.A.?", "Выйти", "Скрытые окна станут доступны. Запреты запуска Windows продолжат действовать."],
  update: ["Установить обновление?", "Установить", "Для перезапуска V.E.R.A. введите мастер-пароль. Скрытые окна станут доступны."],
  autostart: ["Отключить автозапуск?", "Сохранить", "При следующем входе в Windows защита начнёт работать только после ручного запуска V.E.R.A."],
};

export function mountProtection({ page, render, esc, icon }) {
  const native = isTauri();
  let state = { configured: false, enabled: false, apps: [] };
  let candidates = [], selected = "", active, notice = "", exitQueued = false;
  let generation = 0, applied = 0, dismissed = 0;
  const pending = new Map();
  const dialog = document.createElement("dialog");
  dialog.className = "guard-dialog";
  dialog.setAttribute("aria-labelledby", "guard-title");
  document.body.append(dialog);
  const redraw = () => { if (page() === "protection") render(); };
  // The picker closes if the whole page is replaced, even when focus is restored.
  let displayedStatus;
  const statusKey = () => JSON.stringify(state, (field, value) =>
    field === "remaining" ? Math.ceil(value / 60) : value);
  async function refreshStatus() {
    try {
      await read();
      if (displayedStatus !== statusKey()) redraw();
    } catch (error) { report(error); }
  }
  const find = path => state.apps.find(item => key(item.path) === key(path));
  const button = (action, label, path = "", style = "row-action") =>
    `<button type="button" class="${style}" data-guard="${action}" data-target="${esc(path)}">${label}</button>`;

  function captureView() {
    const pane = document.querySelector(".guard-page");
    if (!pane) return;
    const scroll = pane.scrollTop;
    const focused = pane.contains(document.activeElement) ? document.activeElement : null;
    return () => {
      const next = document.querySelector(".guard-page");
      if (!next) return;
      next.scrollTop = scroll;
      if (!focused || dialog.open) return;
      const replacement = focused.id === "guard-select" ? next.querySelector("#guard-select") :
        [...next.querySelectorAll("[data-guard]")].find(el =>
          el.dataset.guard === focused.dataset.guard && el.dataset.target === focused.dataset.target);
      replacement?.focus({preventScroll:true});
    };
  }

  async function read() {
    if (native) {
      const stamp = ++generation;
      const data = await invoke("protection_status");
      // A newer request may still be waiting. Only a newer *result* supersedes this one.
      if (stamp > applied) {
        applied = stamp;
        state = data;
      }
    } else {
      const now = Date.now();
      for (const item of state.apps) {
        if (item.expiresAt) item.remaining = Math.max(0, Math.ceil((item.expiresAt - now) / 1000));
      }
    }
    return state;
  }

  async function load(isCurrent) {
    await read();
    if (!isCurrent()) return;
    let data;
    try {
      ({ data } = await backendRequest("processes.list"));
      if (!isCurrent()) return;
      notice = "";
    } catch {
      if (!isCurrent()) return;
      candidates = [];
      notice = "Не удалось получить список процессов. Можно выбрать файл .exe вручную.";
      return;
    }
    const seen = new Set();
    candidates = data.filter(p => {
      if (!selectable(p) || seen.has(key(p.exe))) return false;
      seen.add(key(p.exe));
      return true;
    }).sort((a,b) => a.name.localeCompare(b.name));
  }

  function processAction(process) {
    if (!selectable(process)) return "";
    const item = find(process.exe);
    return item ? `<button type="button" class="tile-action" data-page="protection">В списке защиты</button>`
      : button("add", "Защитить паролем", process.exe, "tile-action");
  }

  function screen() {
    displayedStatus = statusKey();
    const { apps, enabled, configured } = state;
    const choices = candidates.filter(p => !find(p.exe));
    if (!choices.some(p => p.exe === selected)) selected = "";
    const status = enabled ? "Защита включена" : configured ? "Защита отключена" : "Настройте защиту";
    const row = item => {
      const {path, remaining, hidden, unavailable, launchLocked, launchError} = item;
      const text = !enabled ? "Выключено" : unavailable ? "Окно доступно" : remaining ? `Доступ ещё ${Math.ceil(remaining / 60)} мин.`
        : hidden ? `Скрыто окон · ${hidden}` : "Под паролем";
      const system = !enabled ? "" : !launchLocked
        ? `<div class="guard-system"><span>После выхода из V.E.R.A. запуск разрешён</span>${button("restrict", "Запретить запуск", path)}</div>`
        : `<div class="guard-system ${launchError ? "failed" : "enforced"}">
          <span>${lockIcon}${launchError ? esc(launchError) : "Windows блокирует запуск даже без V.E.R.A."}</span>
          ${launchError ? button("forget", "Убрать запись", path) : button("launch", "Запустить один раз", path, "primary")}
          ${button("release", "Снять запрет", path)}</div>`;
      return `<article class="guard-entry"><div class="guard-row">
        <img alt="" src="${esc(icon({ exe: path }))}"/>
        <div class="guard-filename"><strong>${esc(name(path))}</strong><small title="${esc(path)}">${esc(path)}</small></div>
        <span class="badge ${unavailable ? "blocked" : enabled && !remaining ? "verified" : "neutral"}">${text}</span>
        ${!enabled ? "" : remaining ? button("lock", "Закрыть доступ", path) : launchLocked && !hidden ? "" : button("unlock", launchLocked ? "Открыть окна" : "Разблокировать", path)}
        ${launchLocked ? "" : button("remove", "Убрать", path, "row-action danger-text")}</div>${system}</article>`;
    };
    return `<section class="guard-page">
      <header class="glass guard-overview">
        <div class="guard-badge ${enabled ? "on" : ""}">${lockIcon}</div>
        <div><h2>${status}</h2>
          <p>${configured ? "Для выхода из V.E.R.A. и изменения правил нужен мастер-пароль." :
            "Один мастер-пароль для выбранных приложений, настроек защиты и выхода из V.E.R.A."}</p>
        </div>
        <div class="guard-actions">${!configured ? button("setup", "Задать пароль", "", "primary") :
          button("change", "Сменить пароль") + (enabled ? button("disable", "Отключить защиту") :
            button("enable", "Включить защиту", "", "primary") + button("reset", "Удалить пароль", "", "row-action danger-text"))}</div>
      </header>
      <section class="glass guard-list">
        <header><h2>Приложения <span>${apps.length}</span></h2></header>
        <div class="guard-picker">
          <select id="guard-select" aria-label="Запущенное приложение"><option value="">Выберите запущенное приложение</option>
          ${choices.map(p => `<option value="${esc(p.exe)}" ${selected === p.exe ? "selected" : ""}>${esc(p.name)} · ${esc(p.exe)}</option>`).join("")}</select>
          ${button("pick", "Выбрать .exe…")}
          <button type="button" data-guard="selected" class="primary" ${selected ? "" : "disabled"}>Добавить</button>
        </div>
        ${notice ? `<p role="alert">${esc(notice)}</p>` : ""}
        ${apps.some(a => a.unavailable) ? '<p role="alert">Windows не удалось скрыть некоторые окна. Проверьте, отвечает ли приложение и не запущено ли оно от имени администратора.</p>' : ""}
        ${apps.length ? apps.map(row).join("") : `<div class="guard-empty">${lockIcon}<h3>Список пуст</h3>
          <p>Выберите приложение выше или нажмите «Защитить паролем» в карточке процесса.</p></div>`}
      </section>
      <aside class="guard-note">
        <p>Запрет запуска меняет права только выбранного файла на NTFS. Он не закрывает уже запущенные программы и не распространяется на копии.</p>
        <p>Защита окон действует, пока V.E.R.A. открыта или свёрнута в трей. Окна могут на мгновение появиться на экране. Файлы и уведомления остаются доступными.</p>
        <p>Мониторинг процессов и пресеты на эту защиту не влияют. Для работы после входа в Windows включите автозапуск в настройках.</p>
        ${native ? "" : "<p>Демонстрация в браузере. Используйте только тестовый пароль. Окна Windows не затрагиваются.</p>"}
      </aside>
    </section>`;
  }

  async function change(action, path = "", params = {}) {
    if (native) {
      try {
        const result = await invoke("protection_action", {action, path, ...params});
        applied = ++generation;
        state = result;
      } finally {
        if (action !== "quit" && (action === "restrict" || state.apps.some(a => a.launchLocked))) {
          await read().then(redraw).catch(() => {});
        }
      }
    } else {
      const { demoProtection } = await import("./demo-protection.js");
      state = await demoProtection(state, action, path, params);
    }
    if (["setup","add"].includes(action)) selected = "";
    notice = "";
    if (page() === "processes" && ["setup","add","remove","reset"].includes(action)) render();
    else redraw();
  }

  function close(ok) {
    const current = active;
    if (!current) return;
    active = null;
    dialog.close();
    dialog.replaceChildren();
    if (!ok && current.action === "quit") {
      change("cancel_exit").catch(report);
    }
    current.resolve(ok);
    queueMicrotask(nextPrompt);
  }

  function nextPrompt() {
    if (active) return;
    if (exitQueued) { exitQueued = false; exitPrompt(); return; }
    for (const [id, request] of pending) {
      if (!request.ready) return;
      pending.delete(id);
      const item = find(id);
      if (state.enabled && item && !item.remaining) {
        ask("unlock", item.path);
        break;
      }
    }
  }

  async function enqueuePrompt(path, refresh = true) {
    const id = key(path);
    if (pending.has(id) || (active?.action === "unlock" && key(active.path) === id)) return;
    const request = {ready:false};
    pending.set(id, request);
    try {
      if (refresh) await read();
      request.ready = true;
    } catch (error) {
      if (pending.get(id) === request) {
        pending.delete(id);
        report(error);
      }
    }
    // A tray dismissal clears the queue even if this IPC call is still pending.
    nextPrompt();
  }

  function ask(action, path = "", submit) {
    if (active) return Promise.resolve(false);
    const [title, label, description] = messages[action];
    const hint = action === "unlock" && find(path)?.launchLocked
      ? "Доступ откроется только для уже запущенных окон. Запрет запуска Windows сохранится." : description;
    const create = action === "setup" || action === "change";
    const field = (id, text, fresh = false) => `<label>${text}<input type="password" name="${id}" required maxlength="128"
      autocomplete="${fresh ? "new-password" : "current-password"}" ${fresh ? 'minlength="8"' : ""}></label>`;
    dialog.innerHTML = `<form autocomplete="off">
      <div class="guard-badge">${lockIcon}</div><h2 id="guard-title">${title}</h2>
      ${path ? `<div class="guard-target"><strong>${esc(name(path))}</strong><small>${esc(path)}</small></div>` : ""}
      <p>${hint}</p>
      ${!native && create ? "<p>В браузере используйте только тестовый пароль.</p>" : ""}
      ${action === "setup" ? "" : field("password", "Мастер-пароль")}
      ${create ? field("newPassword", "Новый пароль · от 8 символов", true) + field("repeat", "Повторите пароль", true) : ""}
      ${["unlock","launch"].includes(action) ? '<label>Разрешить доступ к окнам на<select name="minutes"><option value="5">5 минут</option><option value="15">15 минут</option><option value="30">30 минут</option></select></label>' : ""}
      <div role="alert"></div><div class="guard-actions">
      <button class="row-action" type="button" data-cancel>Отмена</button><button class="primary" type="submit">${label}</button></div>
    </form>`;
    const form = dialog.querySelector("form");
    form.querySelector("[data-cancel]").onclick = () => close(false);
    dialog.oncancel = event => { event.preventDefault(); if (!active?.busy) close(false); };
    form.onsubmit = async event => {
      event.preventDefault();
      if (!active || active.busy) return;
      const warning = form.querySelector('[role="alert"]');
      const fields = form.elements;
      const newPassword = fields.newPassword?.value;
      if (create && newPassword !== fields.repeat.value) { warning.textContent = "Пароли не совпадают."; return; }
      const params = { password: fields.password?.value, newPassword, minutes: Number(fields.minutes?.value || 0) };
      active.busy = true;
      warning.textContent = "";
      for (const el of fields) el.disabled = true;
      try {
        if (submit) await submit(params.password);
        else await change(action, path, params);
        close(true);
      } catch (error) {
        active.busy = false;
        for (const el of fields) el.disabled = false;
        if (fields.password) fields.password.value = "";
        form.querySelector("input").focus();
        warning.textContent = error?.message || String(error);
      }
    };
    dialog.showModal();
    form.querySelector("input").focus();
    return new Promise(resolve => { active = { action, resolve, path, busy: false }; });
  }

  function report(error) {
    notice = error?.message || String(error);
    if (page() === "protection") redraw();
    else window.alert(notice);
  }

  async function authorize(action, submit) {
    if ((await read()).configured) return ask(action, "", submit);
    await submit();
    return true;
  }

  document.addEventListener("change", event => {
    if (event.target.id !== "guard-select") return;
    selected = event.target.value;
    document.querySelector('[data-guard="selected"]').disabled = !selected;
  });
  document.addEventListener("click", async event => {
    const control = event.target.closest("[data-guard]");
    if (!control || active) return;
    let { guard: action, target: path = "" } = control.dataset;
    try {
      if (action === "pick") {
        if (!native) throw Error("Выбор файла доступен только в установленной V.E.R.A.");
        path = await open({ multiple: false, filters: [{ name: "Приложения Windows", extensions: ["exe"] }] });
        if (!path) return;
        action = "add";
      }
      if (action === "selected") { path = selected; action = "add"; }
      if (action === "lock") { await change("lock", path); return; }
      if (action === "add" && !state.configured) action = "setup";
      await ask(action, path);
    } catch (error) { report(error); }
  });

  function exitPrompt() {
    if (active?.action === "quit") { dialog.querySelector("input")?.focus(); return; }
    if (active?.busy) { exitQueued = true; return; }
    if (active) close(false);
    ask("quit");
  }

  async function init() {
    if (!native) return;
    const started = dismissed;
    await Promise.all([
      listen("protection-exit", exitPrompt),
      listen("protection-dismiss", () => {
        ++dismissed;
        pending.clear();
        exitQueued = false;
        if (!active?.busy) close(false);
      }),
      listen("protection-warning", () => {
        if (page() !== "protection") report("Окно осталось доступным. Проверьте раздел «Защита приложений».");
      }),
      listen("protection-changed", refreshStatus),
      listen("protection-prompt", ({payload}) => enqueuePrompt(payload)),
    ]);
    await read();
    if (started === dismissed) {
      if (state.exitPending) exitPrompt();
      for (const item of state.apps) if (item.hidden) enqueuePrompt(item.path, false);
    }
    if (page() === "processes" && state.apps.length) render();
    redraw();
  }
  init().catch(report);
  setInterval(() => {
    if (page() === "protection" && state.apps.some(p => p.remaining || p.launchLocked)) refreshStatus();
  }, 15000);
  return { screen, load, processAction, authorize, captureView };
}
