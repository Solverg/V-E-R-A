import "./presets.css";
import { backendRequest, isTauri } from "./api.js";
import { open } from "@tauri-apps/plugin-dialog";
import stack from "./icons/stack-light.svg?raw";
import closeIcon from "./icons/x.svg?raw";
import caret from "./icons/caret-down.svg?raw";
import check from "./icons/check-bold.svg?raw";
import edit from "./icons/pencil-simple.svg?raw";
import copy from "./icons/copy.svg?raw";
import trash from "./icons/trash.svg?raw";

const labels = {
  permanent: "Блокировки", kill_on_launch: "Kill-on-Launch", firewall: "Firewall",
  startup: "Автозапуск", monitoring: "Мониторинг",
};
const keys = Object.keys(labels);
const modes = keys.slice(0, 2);
const esc = value => String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const keyFor = r => r.id || JSON.stringify([r.name.toLowerCase(), r.exe_path.toLowerCase()]);
const time = n => n === 30 ? "30 сек." : (n / 60) + " мин.";
const title = r => r.label || r.name;
const describe = r => r.program
  ? [r.program, r.action === "block" ? "Запрет" : "Разрешение", r.direction === "inbound" ? "Входящие" : "Исходящие",
     r.protocol.toUpperCase(), "Порты " + r.local_port + " → " + (r.remote_port || "any"), "IP " + r.remote_ip, r.profile].join(" · ")
  : r.source || r.exe_path || "Любой путь";
const status = r => !r ? "Нет правила" : r.enabled ? "Включено" : "Выключено";
const button = (action, text, cls = "ps-secondary", index = "") =>
  `<button type="button" class="${cls}" data-act="${action}" data-index="${index}">${text}</button>`;
const iconButton = (action, icon, hint, i = "") =>
  `<button type="button" class="ps-icon" data-act="${action}" data-index="${i}" aria-label="${esc(hint)}" title="${esc(hint)}">${icon}</button>`;

function summary(k, data) {
  if (!data) return "Без изменений";
  if (k === "monitoring") return !data.monitoring_enabled ? "Выключен" :
    data.scan_interval_sec === 60 ? "Каждую минуту" : "Каждые " + time(data.scan_interval_sec);
  const n = data.length, tens = n % 100, digit = n % 10;
  const forms = k === "startup" ? ["запись", "записи", "записей"] : ["правило", "правила", "правил"];
  return n + " " + forms[tens >= 11 && tens <= 14 ? 2 : digit === 1 ? 0 : digit >= 2 && digit <= 4 ? 1 : 2];
}

function differences(plan) {
  const { before, after } = plan;
  const unchanged = [], groups = [];
  for (const k of keys) {
    const rows = [];
    function row(name, detail, from, to, id) {
      const skip = id ? `<label class="ps-keep"><input type="checkbox" data-keep="${esc(id)}"> Оставить как есть</label>` : "";
      rows.push(`<div class="ps-delta"><div><strong>${esc(name)}</strong><small>${esc(detail)}</small></div>
        <span>${esc(from)} → ${esc(to)}${skip}</span></div>`);
    }
    if (k === "monitoring") {
      for (const [field, name] of Object.entries({monitoring_enabled:"Мониторинг", scan_interval_sec:"Интервал", show_notifications:"Уведомления"})) {
        const show = v => field === "scan_interval_sec" ? time(v) : v ? "Вкл." : "Выкл.";
        if (before[k][field] !== after[k][field]) row(name, "", show(before[k][field]), show(after[k][field]));
      }
    } else {
      const old = new Map((before[k] || []).map(r => [keyFor(r), r]));
      const next = new Map((after[k] || []).map(r => [keyFor(r), r]));
      for (const key of new Set([...old.keys(), ...next.keys()])) {
        const a = old.get(key), b = next.get(key);
        const changed = a && b && (describe(a) !== describe(b) || title(a) !== title(b));
        if (changed || a?.enabled !== b?.enabled) {
          row(title(b || a), changed ? title(a) + " · " + describe(a) + " → " + describe(b) : describe(b || a),
            status(a), status(b), (b || a).id);
        }
      }
    }
    if (!rows.length) unchanged.push(labels[k]);
    else groups.push(`<section class="ps-group"><h3>${labels[k]}</h3>${rows.join("")}</section>`);
  }
  const start = !before.monitoring.monitoring_enabled && after.monitoring.monitoring_enabled;
  const warnings = [...plan.issues];
  const affected = modes.flatMap(k => !start && k === "kill_on_launch" ? [] :
    after[k].filter(r => r.enabled && (start || !before[k].some(a => keyFor(a) === keyFor(r) && a.enabled))).map(r => r.name));
  if (!after.monitoring.monitoring_enabled) warnings.push("Мониторинг выключен. Правила процессов не выполняются.");
  else if (affected.length) warnings.push(`При ${start?"старте мониторинга":"следующей проверке"} могут завершиться ${affected.join(", ")}. Сохраните работу.`);
  if (!start && !unchanged.includes(labels.kill_on_launch) && after.kill_on_launch.some(r=>r.enabled)) warnings.push("Kill-on-Launch сработает при следующем старте мониторинга.");
  if (!unchanged.includes(labels.firewall)) warnings.push("Для изменения Firewall Windows может запросить права администратора.");
  if (!unchanged.includes(labels.startup)) warnings.push("Изменения автозапуска вступят в силу при следующем входе в Windows.");
  return (groups.join("") || '<p class="ps-hint">Текущие настройки уже совпадают.</p>') +
    (unchanged.length ? `<details class="ps-unchanged"><summary>Без изменений · ${unchanged.join(", ")}</summary>
      <div data-unchanged="${keys.filter(k=>unchanged.includes(labels[k])).join(",")}"></div></details>` : "") +
    warnings.map(w => `<p class="ps-warn">${esc(w)}</p>`).join("");
}

function returnChoices(conflicts = []) {
  if (!conflicts.length) return "";
  return `<section class="ps-group"><h3>Какой режим оставить?</h3>
    <p class="ps-hint">Правила пересекаются с исходными блокировками. Для каждой программы можно оставить один режим.</p>
    ${conflicts.map(({id,name,mode})=>`<label class="ps-item"><span>${esc(name)}</span>
      <select data-return-mode="${esc(id)}" aria-label="Режим для ${esc(name)}">
        ${modes.map(k=>`<option value="${k}" ${k===mode?"selected":""}>${labels[k]}</option>`).join("")}
      </select></label>`).join("")}</section>`;
}

export function mountPresets({ refresh, page, guard }) {
  const holder = document.createElement("div");
  holder.className = "ps-holder";
  holder.innerHTML = `<button class="ps-trigger" aria-expanded="false" aria-haspopup="true" disabled><span>Пресеты</span>${caret}</button>
    <div class="ps-menu" hidden></div>`;
  document.querySelector(".topbar-actions").prepend(holder);
  const [trigger, menu] = holder.children;
  const dialog = document.createElement("dialog");
  dialog.className = "ps-dialog";
  dialog.setAttribute("aria-labelledby","ps-title");
  const notice = document.createElement("div");
  notice.className = "ps-notice";
  notice.setAttribute("role","status");
  notice.hidden = true;
  document.body.append(dialog, notice);

  let state = {presets:[]}, timer, busy = false, draft, available, selected, expanded, transition, drift;
  const call = async (action, payload={}) => (await backendRequest("presets." + action, payload)).data;
  const active = () => state.presets.find(p => p.id === state.active_id);
  const profile = i => state.presets[i];
  const actionBar = (text, action, back="close") =>
    `<div class="ps-actions">${button(action,text,"ps-main")}${button(back,"Отмена")}</div>`;

  function toast(message) {
    clearTimeout(timer);
    notice.textContent = message;
    notice.hidden = false;
    timer = setTimeout(()=>notice.hidden = true, 4200);
  }
  function openDialog(heading, content) {
    dialog.innerHTML = `<div class="ps-sheet">
      <header><span>${stack}</span><h2 id="ps-title">${esc(heading)}</h2>${iconButton("close",closeIcon,"Закрыть")}</header>
      <p class="ps-error" role="alert" hidden></p>${content}</div>`;
    if (!dialog.open) dialog.showModal();
    dialog.scrollTop = 0;
  }
  function failure(err) {
    const box = dialog.querySelector(".ps-error");
    const message = err?.message || String(err);
    if (!dialog.open || !box) return toast(message);
    box.hidden = false;
    box.textContent = message;
    box.scrollIntoView({block:"nearest"});
  }
  function hideMenu() {
    menu.hidden = true;
    trigger.setAttribute("aria-expanded", "false");
  }
  function drawStatus() {
    const label = state.pending ? "Восстановить" : active()?.name || "Без пресета";
    trigger.querySelector("span").textContent = label;
    trigger.title = label;
    trigger.classList.toggle("ps-active", !!active());
    const type = {blocked:"permanent",kill_on_launch:"kill_on_launch",settings:"monitoring",firewall:"firewall",startup:"startup"}[page()];
    const context = document.querySelector("#ps-context");
    if (context) context.remove();
    if (active() && type) {
      const hint = document.createElement("span");
      hint.id = "ps-context";
      const included = active().categories[type];
      hint.textContent = included ? " · В пресете" : " · Вне пресета";
      hint.title = included ? "Изменения сохраняются в «"+active().name+"»" : "Применяются обычные настройки";
      if (!included) {
        const add = document.createElement("button");
        add.textContent = "Добавить в пресет";
        add.onclick = ()=>run(async()=>{
          hideMenu();
          if (!await guard()) return;
          await sync();
          await editor(active());
          await act("expand",type);
        });
        hint.append(add);
      }
      document.querySelector("#eye").append(hint);
    }
  }
  async function sync() {
    state = await call("list");
    drawStatus();
  }
  async function checkWindows() {
    const p = active();
    if (!p || !["startup","firewall"].some(k=>p.categories[k]?.length)) return;
    const plan = await call("preview",{id:p.id,revision:state.revision});
    if (plan.issues.length || ["startup","firewall"].some(k=>JSON.stringify(plan.before[k])!==JSON.stringify(plan.after[k]))) {
      drift = p.id;
      toast("Настройки Windows отличаются от пресета. Откройте меню пресетов для сверки.");
    }
  }
  async function run(fn) {
    if (busy) return;
    busy = true;
    trigger.disabled = true;
    dialog.classList.add("ps-busy");
    dialog.setAttribute("aria-busy","true");
    try { await fn(); }
    catch (err) { failure(err); }
    finally {
      busy = false;
      trigger.disabled = false;
      dialog.classList.remove("ps-busy");
      dialog.setAttribute("aria-busy","false");
    }
  }
  function recovery() {
    openDialog("Восстановление настроек",`<p>Переход между пресетами был прерван. До восстановления проверка процессов и изменения правил приостановлены.</p>
      ${actionBar("Повторить восстановление","recover")}`);
  }
  async function showMenu() {
    await sync();
    if (state.pending) return recovery();
    const item = (name, i, chosen) => button("switch", `${chosen ? check : stack}<span>${esc(name)}</span>`,chosen?"ps-current":"",i);
    menu.innerHTML = `<strong>Мои пресеты</strong>
      ${drift && drift===state.active_id ? button("switch","Сверить с Windows","ps-new",state.presets.indexOf(active())) : ""}
      <div>
      ${item("Без пресета",-1,!active())}
      ${state.presets.map((p,i)=>item(p.name,i,p.id===state.active_id)).join("")}</div>
      ${!state.presets.length?'<p>Сохраните настройки для разных ситуаций.</p>':""}
      ${button("new","Создать пресет","ps-new")}
      ${button("manage","Управление пресетами","")}`;
    menu.hidden = false;
    trigger.setAttribute("aria-expanded","true");
  }
  function manage() {
    openDialog("Мои пресеты",state.presets.map((p,i)=>`<div class="ps-saved">
      ${button("switch",`<b>${esc(p.name)}${active()===p?" · Активен":""}</b><small>${keys.filter(k=>p.categories[k]).map(k=>labels[k]).join(" · ")}</small>`,"ps-profile",i)}
      ${iconButton("edit",edit,"Изменить "+p.name,i)}${iconButton("copy",copy,"Дублировать "+p.name,i)}
      ${iconButton("delete",trash,"Удалить "+p.name,i)}</div>`).join("") +
      (!state.presets.length?"<p>Сохраните текущие настройки, чтобы возвращаться к ним в любой момент.</p>":"") +
      `<div class="ps-actions">${button("new","Создать пресет","ps-main")}</div>`);
  }

  async function ensureData(wanted) {
    const missing = wanted.filter(k=>!available[k]);
    if (!missing.length) return;
    const data = await call("capture",{keys:missing});
    Object.assign(available,data);
    for (const key of missing) draft.categories[key] ??= structuredClone(data[key]);
  }
  async function editor(source, duplicate=false) {
    available = {};
    draft = source ? structuredClone(source) : { name:"", categories:{} };
    if (duplicate) {
      delete draft.id;
      draft.name = (draft.name.slice(0,65) + " · копия");
    }
    selected = new Set(Object.keys(draft.categories));
    expanded = null;
    openDialog(draft.id?"Изменить пресет":duplicate?"Копия пресета":"Новый пресет",`
      <form id="ps-form">
        <label class="ps-name">Название пресета<input type="text" id="ps-name" required autocomplete="off"
          maxlength="80" placeholder="Например, Работа" value="${esc(draft.name)}"></label>
        <div class="ps-heading"><h3>Что сохранить</h3>${button("all","","ps-count")}</div>
        <div id="ps-rows"></div>
        <p class="ps-hint" id="ps-hint"></p>
        <div class="ps-actions"><button class="ps-main" type="submit" disabled>${draft.id?"Сохранить изменения":"Сохранить пресет"}</button>${button("close","Отмена")}</div>
      </form>`);
    await ensureData([...modes,"monitoring"]);
    drawRows();
    dialog.querySelector("#ps-name").focus();
  }
  function validate() {
    const name = draft.name.trim();
    const duplicate = state.presets.some(p=>p.id!==draft.id && p.name.toLowerCase()===name.toLowerCase());
    const conflict = modes.every(k=>selected.has(k)) && draft.categories.permanent.some(r=>
      draft.categories.kill_on_launch.some(other=>r.name.toLowerCase()===other.name.toLowerCase() &&
        (!r.exe_path || !other.exe_path || keyFor(r)===keyFor(other))));
    const msg = duplicate?"Такое имя уже занято.":conflict?"Проверьте пересекающиеся правила в двух режимах.":"";
    dialog.querySelector("#ps-hint").textContent = msg || (selected.size?"При переключении изменятся только выбранные категории.":"Выберите хотя бы одну категорию.");
    dialog.querySelector("#ps-form .ps-main").disabled = !selected.size || !name || !!msg;
  }
  function details(k, data) {
    if (k === "monitoring") return `<div class="ps-monitor">
      <label><input type="checkbox" data-monitor="monitoring_enabled" ${data.monitoring_enabled?"checked":""}> Мониторинг включён</label>
      <label>Интервал <select data-monitor="scan_interval_sec">${[30,60,180,300,600].map(n=>
        `<option value="${n}" ${data.scan_interval_sec===n?"selected":""}>${time(n)}</option>`).join("")}</select></label>
      <label><input type="checkbox" data-monitor="show_notifications" ${data.show_notifications?"checked":""}> Уведомления</label>
    </div>`;
    const choices = new Map((available[k]||[]).map(r=>[keyFor(r),r]));
    for (const r of data) choices.set(keyFor(r),r);
    const rows = [...choices.values()].map((r,i)=>{
      const picked=data.find(v=>keyFor(v)===keyFor(r));
      return `<label class="ps-item"><span>${esc(title(r))}<small>${esc(describe(r))}</small></span>
        <select data-entry="${i}" aria-label="${esc(title(r))}">
          <option value="skip" ${!picked?"selected":""}>${modes.includes(k)?"Без правила":"Пропустить"}</option>
          <option value="on" ${picked?.enabled?"selected":""}>Включено</option>
          <option value="off" ${picked&&!picked.enabled?"selected":""}>Выключено</option>
        </select></label>`;
    }).join("");
    available[k]=[...choices.values()];
    const empty = modes.includes(k)?"При применении список этого режима будет очищен.":"Нет выбранных записей. Новые записи можно добавить в разделе «"+labels[k]+"».";
    return `${rows}${!data.length?`<p class="ps-warn">${empty}</p>`:""}
      ${modes.includes(k)?`<div class="ps-tools">${button("choose","Добавить процесс","ps-link")}
        ${isTauri()?button("file","Выбрать .exe","ps-link"):""}${button("clear","Очистить список","ps-link")}</div><div id="ps-picker"></div>`:""}`;
  }
  function drawRows() {
    const count=dialog.querySelector(".ps-count");
    count.textContent = selected.size+" из 5";
    count.title = selected.size===keys.length?"Снять выделение":"Выбрать все";
    count.setAttribute("aria-label",count.title);
    dialog.querySelector("#ps-rows").innerHTML=keys.map(k=>{
      const included=selected.has(k), opened=expanded===k;
      return `<div class="ps-category"><div class="ps-row">
        <label><input type="checkbox" data-key="${k}" ${included?"checked":""}>${check}${labels[k]}</label>
        <button type="button" class="ps-summary" aria-expanded="${opened}" aria-label="Настроить · ${labels[k]}" title="Настроить категорию" data-act="expand" data-index="${k}">
          ${summary(k,included&&draft.categories[k])}${caret}</button></div>
        ${opened?`<div class="ps-detail">${details(k,draft.categories[k])}${button("collapse","Готово","ps-link")}</div>`:""}</div>`;
    }).join("");
    validate();
  }
  function addProcess(path) {
    if (!path) return;
    const row = {name:path.split(/[\\/]/).pop(),exe_path:path,enabled:true};
    const list = draft.categories[expanded];
    if (!list.some(item=>keyFor(item)===keyFor(row))) list.push(row);
    drawRows();
  }

  async function preview(payload) {
    const plan = await call("preview",payload);
    const name=state.presets.find(p=>p.id===payload.id)?.name;
    transition={...payload,token:plan.token};
    openDialog(payload.remove_active?"Восстановить и удалить?":payload.draft?"Применить изменения?":name?"Включить пресет «"+name+"»?":"Вернуться к обычным настройкам?",
      (payload.remove_active?"<p>Активный пресет будет удалён после восстановления настроек.</p>":"")+
      returnChoices(plan.conflicts) + differences(plan) + actionBar(payload.remove_active?"Вернуться и удалить":payload.draft?"Применить":name?"Переключиться":"Восстановить","apply",payload.draft?"back":"close"));
    const untouched=dialog.querySelector("[data-unchanged]");
    if (untouched) untouched.parentElement.addEventListener("toggle",async()=>{
      if (!untouched.parentElement?.open || untouched.textContent) return;
      const all=untouched.dataset.unchanged.split(",");
      untouched.textContent="Читаем текущие настройки…";
      try {
        const current=await call("capture",{keys:all});
        untouched.innerHTML=all.map(k=>{
          const data=current[k];
          const text=k==="monitoring"?summary(k,data)+(data.show_notifications?" · Уведомления включены":" · Уведомления выключены"):
            data.map(r=>esc(title(r))+" · "+status(r)).join("<br>") || summary(k,data);
          return `<p><b>${labels[k]}</b><br>${text}</p>`;
        }).join("");
      } catch(err) { untouched.textContent=err.message || String(err); }
    });
  }

  async function save() {
    const data = {id:draft.id,name:draft.name.trim(),categories:Object.fromEntries([...selected].map(k=>[k,draft.categories[k]]))};
    if (draft.id && draft.id===state.active_id) {
      if (!await guard()) return;
      return preview({id:draft.id,draft:data,revision:state.revision});
    }
    state = await call("save",{draft:data,revision:state.revision});
    drawStatus();
    const i=state.presets.findIndex(p=>p.id===state.saved_id);
    openDialog("Пресет сохранён",`<p class="ps-title">${esc(data.name)}</p>
      <p class="ps-hint">${[...selected].map(k=>labels[k]).join(" · ")}</p>
      <p>Текущие настройки пока не изменились. Перед переключением можно проверить разницу.</p>
      <div class="ps-actions">${button("switch","Перейти к пресету","ps-main",i)}${button("close","Готово")}</div>`);
  }
  async function act(action,i) {
    const p = profile(i);
    switch(action) {
      case "close": dialog.close(); break;
      case "manage": manage(); break;
      case "new": case "copy": case "edit":
        if (await guard()) {
          await sync();
          await editor(action==="new"?null:state.presets.find(x=>x.id===p.id),action==="copy");
        }
        break;
      case "all":
        if (selected.size===keys.length) selected.clear();
        else {
          await ensureData(keys);
          selected = new Set(keys);
        }
        expanded=null; drawRows(); break;
      case "expand":
        await ensureData([i]); selected.add(i);
        expanded=expanded===i?null:i; drawRows();
        dialog.querySelector(".ps-detail")?.scrollIntoView({block:"nearest"});
        break;
      case "clear": draft.categories[expanded]=[]; drawRows(); break;
      case "collapse": expanded=null; drawRows(); break;
      case "file": addProcess(await open({multiple:false,directory:false,filters:[{name:"Приложения Windows",extensions:["exe"]}]})); break;
      case "choose": {
        const apps=(await backendRequest("processes.list")).data.filter(r=>!r.is_vera_process&&r.exe?.toLowerCase().endsWith(".exe"));
        const files=[...new Set(apps.map(r=>r.exe))];
        dialog.querySelector("#ps-picker").innerHTML=`<select id="ps-process" aria-label="Запущенное приложение"><option value="">Выберите приложение</option>
          ${files.map(v=>`<option value="${esc(v)}">${esc(v.split(/[\\/]/).pop())} · ${esc(v)}</option>`).join("")}</select>`;
        dialog.querySelector("#ps-process").focus();
        break;
      }
      case "delete":
        if (p.id===state.active_id) {
          if (await guard()) {
            await sync();
            if (p.id!==state.active_id) return manage();
            await preview({id:null,remove_active:true,revision:state.revision});
          }
        } else openDialog("Удалить пресет?",`<p>Удалить «${esc(p.name)}»? Текущие настройки сохранятся.</p>
          <div class="ps-actions">${button("remove","Удалить","ps-danger",i)}${button("manage","Отмена")}</div>`);
        break;
      case "remove":
        state=await call("delete",{id:p.id,revision:state.revision}); manage(); break;
      case "switch":
        if (!p&&!active()) { dialog.close(); return; }
        if (await guard()) {
          await sync();
          await preview({id:p?.id??null,revision:state.revision});
        }
        break;
      case "back":
        await editor({id:draft.id,name:draft.name,categories:transition.draft.categories});
        break;
      case "apply": case "recover": {
        if (action==="apply") {
          const skipped=[...dialog.querySelectorAll("[data-keep]:checked")].map(el=>el.dataset.keep);
          if (skipped.length) return preview({...transition,skip:[...(transition.skip||[]),...skipped]});
        }
        try {
          state=await call(action,action==="apply"?transition:{});
        } catch (err) {
          await sync();
          if (state.pending) recovery();
          throw err;
        }
        drift = null;
        dialog.close();
        await refresh();
        drawStatus();
        toast(active()?"Активен пресет «"+active().name+"»":"Обычные настройки восстановлены");
        break;
      }
    }
  }
  trigger.addEventListener("click",()=>menu.hidden?run(showMenu):hideMenu());
  document.addEventListener("pointerdown",ev=>{if(!holder.contains(ev.target))hideMenu()});
  document.addEventListener("keydown",ev=>{if(ev.key==="Escape")hideMenu()});
  dialog.addEventListener("cancel",e=>{if(busy)e.preventDefault()});
  for(const root of [menu,dialog]) root.addEventListener("click",event=>{
    const b=event.target.closest("[data-act]");
    if(!b)return;
    hideMenu();
    run(()=>act(b.dataset.act,b.dataset.index));
  });
  dialog.addEventListener("submit",event=>{
    event.preventDefault(); event.stopPropagation();
    if(event.target.id==="ps-form")run(save);
  });
  dialog.addEventListener("input",ev=>{
    if(ev.target.id==="ps-name") { draft.name=ev.target.value; validate(); }
  });
  dialog.addEventListener("change",ev=>{
    const field=ev.target;
    if (field.dataset.returnMode) {
      const return_modes=Object.fromEntries([...dialog.querySelectorAll("[data-return-mode]")].map(el=>[el.dataset.returnMode,el.value]));
      const keep=[...dialog.querySelectorAll("[data-keep]:checked")].map(el=>el.dataset.keep);
      // Keep the old preview valid if the new request fails.
      field.value=field.querySelector("option[selected]").value;
      return run(async()=>{
        await preview({...transition,return_modes});
        for(const el of dialog.querySelectorAll("[data-keep]"))el.checked=keep.includes(el.dataset.keep);
      });
    }
    const {key,monitor,entry}=field.dataset;
    if(key) run(async()=>{
      try {
        if(field.checked){await ensureData([key]);selected.add(key)}
        else selected.delete(key);
        if(expanded===key)expanded=null;
      }finally{
        drawRows();
        dialog.querySelector(`[data-key="${key}"]`)?.focus({preventScroll:true});
      }
    });
    else if(monitor){
      draft.categories.monitoring[monitor]=field.type==="checkbox"?field.checked:Number(field.value);
      drawRows();
    } else if(entry!==undefined){
      const item=available[expanded][entry];
      const values=draft.categories[expanded].filter(r=>keyFor(r)!==keyFor(item));
      if(field.value!=="skip")values.push({...item,enabled:field.value==="on"});
      draft.categories[expanded]=values;
      drawRows();
    } else if(field.id==="ps-process")addProcess(field.value);
  });
  run(async()=>{await sync();if(state.pending)recovery();else await checkWindows()});
  return {drawStatus};
}
