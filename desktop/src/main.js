import "./styles.css";
import { version as appVersion } from "../package.json";
import { mountPresets } from "./presets.js";
import { backendRequest, isTauri } from "./api.js";
import { invoke } from "@tauri-apps/api/core";
import { open } from "@tauri-apps/plugin-dialog";
import { checkForUpdate, downloadUpdate, installDownloadedUpdate } from "./updater.js";
import { mountProtection } from "./protection.js";
import { mountWindowFrame } from "./frame.js";
import { mountDesktopGlass } from "./glass.js";
import { navigation } from "./navigation.js";
import "./glass.css";
const S={page:"processes",processes:[],rules:[],network:[],firewall:[],firewallApps:[],firewallProgramMode:"running",firewallManualProgram:"",startup:[],settings:{},history:[],q:"",external:false,firewallNotice:"",signatureStatuses:new Map(),pendingSignatureChecks:new Map(),signatureObserver:null,signatureTimer:null,signatureRequestInFlight:false,processIcons:new Map(),attemptedProcessIcons:new Set(),pendingProcessIcons:new Map(),iconObserver:null,iconTimer:null,iconRequestInFlight:false,expandedProcessGroups:new Set(),assistantSettings:{},assistantModel:"",assistantBusy:false,assistantDraft:"",assistantError:"",settingsDraft:{},settingsLoading:false,settingsSaving:false,settingsDirty:false,settingsNotice:"",settingsNoticeError:false,settingsTesting:false,networkRequestId:null,networkTimer:null,loadGeneration:0};
const P={processes:["Активные процессы","V.E.R.A. · EXECUTIVE PROTECTION"],network:["Network Radar","V.E.R.A. · NETWORK VISIBILITY"],firewall:["Firewall","V.E.R.A. · WINDOWS FIREWALL RULES"],startup:["Автозапуск","V.E.R.A. · STARTUP CONTROL"],blocked:["Блокировки","V.E.R.A. · RELIABILITY RULES"],assistant:["V.E.R.A. Assistant","VERIFIED EXECUTIVE & RELIABILITY ASSISTANT"],settings:["Настройки","V.E.R.A. · SYSTEM PREFERENCES"]};
const $=s=>document.querySelector(s),e=v=>String(v??"").replace(/[&<>'"]/g,c=>({"&":"&amp;","<":"&gt;",">":"&gt;","'":"&#39;",'"':"&quot;"}[c]));
const errorText=err=>{if(err?.message)return err.message;if(typeof err==="string"&&err.trim())return err;try{let value=JSON.stringify(err);if(value&&value!=="{}")return value}catch{}return "Неизвестная ошибка IPC. Проверьте, что V.E.R.A. запущена из release-сборки."};
const signatureKey=process=>String(process.exe||"").trim().toLowerCase();
const FALLBACK_PROCESS_ICON=`data:image/svg+xml,${encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="9" fill="#2d3558"/><path d="M9 10.5h14v11H9z" fill="#9ba9df"/><path d="M11 13h4v2h-4zm0 4h7v2h-7z" fill="#59678f"/><circle cx="20.5" cy="18" r="1.5" fill="#d7e1ff"/></svg>')}`;
const processIconKey=process=>String(process.exe||"").trim().toLowerCase();
function processIconSource(process){return S.processIcons.get(processIconKey(process))||FALLBACK_PROCESS_ICON}
function updateProcessIconElements(key,source){document.querySelectorAll("[data-process-icon]").forEach(image=>{if(image.dataset.processIcon===key)image.src=source})}
function queueProcessIconChecks(processes){for(let process of processes){let key=processIconKey(process);if(!key||S.attemptedProcessIcons.has(key)||S.pendingProcessIcons.has(key))continue;S.pendingProcessIcons.set(key,{pid:process.pid,exe:process.exe})}if(!S.pendingProcessIcons.size||S.iconRequestInFlight)return;clearTimeout(S.iconTimer);S.iconTimer=setTimeout(flushProcessIconChecks,25)}
async function flushProcessIconChecks(){if(S.iconRequestInFlight||!S.pendingProcessIcons.size)return;let batch=[...S.pendingProcessIcons.entries()].slice(0,32);batch.forEach(([key])=>S.pendingProcessIcons.delete(key));S.iconRequestInFlight=true;try{let response=await backendRequest("processes.icons",{processes:batch.map(([,process])=>process)}),received=new Map(response.data.map(process=>[processIconKey(process),process.icon||FALLBACK_PROCESS_ICON]));for(let [key] of batch){let source=received.get(key)||FALLBACK_PROCESS_ICON;S.processIcons.set(key,source);S.attemptedProcessIcons.add(key);updateProcessIconElements(key,source)}}catch{for(let [key] of batch){S.processIcons.set(key,FALLBACK_PROCESS_ICON);S.attemptedProcessIcons.add(key);updateProcessIconElements(key,FALLBACK_PROCESS_ICON)}}finally{S.iconRequestInFlight=false;if(S.pendingProcessIcons.size)queueProcessIconChecks([])}}
function observeVisibleProcessIcons(){S.iconObserver?.disconnect();if(S.page!=="processes")return;let rows=[...document.querySelectorAll("[data-process-row]")],byPid=new Map(S.processes.map(process=>[String(process.pid),process]));let queueRows=entries=>queueProcessIconChecks(entries.filter(entry=>entry.isIntersecting).map(entry=>byPid.get(entry.target.dataset.pid)).filter(Boolean));if(!rows.length)return;if(!("IntersectionObserver" in window)){queueProcessIconChecks(rows.slice(0,20).map(row=>byPid.get(row.dataset.pid)).filter(Boolean));return}S.iconObserver=new IntersectionObserver(queueRows,{root:document.querySelector(".process-feed-scroll")||document.querySelector(".table-wrap"),rootMargin:"120px 0px",threshold:.01});rows.forEach(row=>S.iconObserver.observe(row))}
function applySignatureStatuses(processes){return processes.map(process=>({...process,security_status:S.signatureStatuses.get(signatureKey(process))??process.security_status}))}
function queueSignatureChecks(processes){for(let process of processes){let key=signatureKey(process);if(process.security_status!=="unchecked"||!key||S.signatureStatuses.has(key)||S.pendingSignatureChecks.has(key))continue;S.pendingSignatureChecks.set(key,{pid:process.pid,exe:process.exe})}if(!S.pendingSignatureChecks.size||S.signatureRequestInFlight)return;clearTimeout(S.signatureTimer);S.signatureTimer=setTimeout(flushSignatureChecks,50)}
async function flushSignatureChecks(){if(S.signatureRequestInFlight||!S.pendingSignatureChecks.size)return;let processes=[...S.pendingSignatureChecks.values()];S.pendingSignatureChecks.clear();S.signatureRequestInFlight=true;try{let response=await backendRequest("processes.verify_signatures",{processes});for(let result of response.data)S.signatureStatuses.set(signatureKey(result),result.security_status);S.processes=applySignatureStatuses(S.processes);if(S.page==="processes")render()}catch{}finally{S.signatureRequestInFlight=false;if(S.pendingSignatureChecks.size)queueSignatureChecks([])}}
function observeVisibleProcesses(){S.signatureObserver?.disconnect();if(S.page!=="processes")return;let rows=[...document.querySelectorAll("[data-process-row]")],byPid=new Map(S.processes.map(process=>[String(process.pid),process]));let queueRows=entries=>queueSignatureChecks(entries.filter(entry=>entry.isIntersecting).map(entry=>byPid.get(entry.target.dataset.pid)).filter(Boolean));if(!rows.length)return;if(!("IntersectionObserver" in window)){queueSignatureChecks(rows.slice(0,20).map(row=>byPid.get(row.dataset.pid)).filter(Boolean));return}S.signatureObserver=new IntersectionObserver(queueRows,{root:document.querySelector(".process-feed-scroll")||document.querySelector(".table-wrap"),threshold:0.01});rows.forEach(row=>S.signatureObserver.observe(row))}
$("#app").innerHTML=`<main class="shell"><aside class="sidebar glass"><div class="brand"><span class="brand-mark"><span></span></span><span>V.E.R.A.</span></div><p class="brand-caption">Verified Executive &amp; Reliability Assistant</p><nav aria-label="Разделы">${navigation}</nav><div class="sidebar-footer"><span class="pulse"></span><span id="backend">Подключение…</span></div></aside><section class="content"><header class="topbar glass"><div><p id="eye" class="eyebrow"></p><h1 id="title"></h1></div><div class="topbar-actions"><button id="go-settings" class="icon-button">⚙</button><button id="refresh" class="primary">↻ Обновить</button></div></header><div id="view" class="workspace"></div></section></main>`;
function workspacePanel(body) {
  return `<section class="workspace-panel glass">${body}<footer>V.E.R.A. · Verified Executive &amp; Reliability Assistant</footer></section>`;
}

const empty=(t,d)=>`<div class="empty-state"><span>◌</span><h2>${e(t)}</h2><p>${e(d)}</p></div>`, table=(head,rows,cols)=>`<section class="process-card"><div class="table-wrap"><table><thead>${head}</thead><tbody>${rows||`<tr><td colspan="${cols}" class="empty">Нет данных</td></tr>`}</tbody></table></div></section>`;
function countryFlag(ip){
  let code=String(ip?.country_code||"").trim().toLowerCase();
  if(!/^[a-z]{2}$/.test(code))return "";
  let country=ip.country_name||ip.country_code;
  return `<span class="ip-flag-glass" title="${e(country)}"><img src="https://flagcdn.com/${code}.svg" width="40" height="28" alt="Флаг: ${e(country)}" onerror="this.closest('.ip-flag-glass')?.remove()"></span>`;
}
function process(){let a=S.processes.filter(x=>!S.q||`${x.name} ${x.exe} ${x.pid}`.toLowerCase().includes(S.q.toLowerCase())),m=S.stats||{};return `<section class="metrics"><article class="metric glass"><div><small>ВСЕГО ПРОЦЕССОВ</small><strong>${m.total_processes??a.length}</strong></div></article><article class="metric glass"><div><small>АКТИВНЫЕ ПРАВИЛА</small><strong>${m.active_rules??0}</strong></div></article><article class="metric glass"><div><small>ЗА СЕССИЮ</small><strong>${m.session_terminated??0}</strong></div></article></section><section class="process-card glass"><div class="table-toolbar"><label class="search">⌕ <input id="search" value="${e(S.q)}" placeholder="Поиск по имени, PID или пути"></label></div>${table(`<tr><th>ПРОЦЕСС</th><th>PID</th><th>CPU</th><th>ПАМЯТЬ</th><th>СТАТУС</th><th></th></tr>`,a.map(x=>`<tr data-process-row data-pid="${x.pid}"><td><b>${e(x.name)}</b><small>${e(x.exe||"Путь недоступен")}</small></td><td>${x.pid}</td><td>${Number(x.cpu_percent).toFixed(1)}%</td><td>${Number(x.memory_mb).toFixed(0)} MB</td><td><span class="badge ${x.is_blocked?"blocked":x.security_status==="verified"?"verified":"neutral"}">${x.is_blocked?"Блокируется":x.security_status==="verified"?"Проверен":x.exe?"Проверка…":"Недоступно"}</span></td><td><button class="row-action" data-rule="${e(x.name)}" data-exe="${e(x.exe)}" data-blocked="${x.is_blocked}">${x.is_blocked?"Снять":"Блокировать"}</button><button class="row-action" data-kill="${x.pid}" data-name="${e(x.name)}" data-exe="${e(x.exe)}">Завершить</button><button class="row-action" data-ai="${e(x.name)}" data-exe="${e(x.exe)}" data-security="${x.security_status}">AI</button></td></tr>`).join(""),6)}</section>`}
function network(){let a=S.network.filter(x=>(!S.external||x.address_type==="public")&&(!S.q||`${x.process_name} ${x.pid} ${x.remote_address}`.toLowerCase().includes(S.q.toLowerCase()))),ip=S.ip||{};return `<section class="process-card network-panel"><div class="secondary-head network-summary"><div class="external-ip">${countryFlag(ip)}<div><small>ВНЕШНИЙ IP</small><h2>${e(ip.ip||"Недоступен")}</h2><p>${e(ip.error||[ip.city,ip.country_name,ip.provider,ip.asn].filter(Boolean).join(" · "))}</p></div></div><button id="ip" class="row-action">Обновить IP</button></div><div class="table-toolbar"><label class="search">⌕ <input id="search" value="${e(S.q)}" placeholder="Процесс, PID или адрес"></label><label><input id="external" type="checkbox" ${S.external?"checked":""}> Только внешние</label></div>${table(`<tr><th>ПРОЦЕСС</th><th>PID</th><th>LOCAL</th><th>REMOTE</th><th>СТАТУС</th><th>РИСК</th><th></th></tr>`,a.map(x=>`<tr><td><b>${e(x.process_name)}</b><small>${e(x.process_path)}</small></td><td>${x.pid}</td><td>${e(x.local_address)}:${x.local_port??""}</td><td>${e(x.remote_address||"—")}:${x.remote_port??""}</td><td>${e(x.status)}</td><td>${e(x.risk)}</td><td>${x.process_path?`<button class="row-action" data-open="${e(x.process_path)}">Открыть</button>`:""}</td></tr>`).join(""),7)}</section>`}
function firewallApps(){let seen=new Set();return S.firewallApps.filter(app=>{let path=String(app.exe||"").trim(),key=path.toLowerCase();if(!/\.exe$/i.test(path)||seen.has(key))return false;seen.add(key);return true}).sort((a,b)=>String(a.name||"").localeCompare(String(b.name||""),"ru"))}
function firewallAppName(program){let app=firewallApps().find(item=>item.exe===program);return app?.name||String(program||"").split(/[/\\\\]/).pop()||"Выбранное приложение"}
function firewallSummary(program,action){let app=firewallAppName(program);if(!program)return "Выберите приложение — путь к .exe подставится автоматически.";return action==="allow"?`${app} будет разрешён исходящий доступ к сети.`:`${app} не сможет устанавливать исходящие соединения в любых сетях.`}
function firewall(){let apps=firewallApps(),hasApps=apps.length>0,manual=S.firewallProgramMode==="manual",programControl=manual?`<label class="firewall-program-field">Путь к .exe<input id="firewall-program" name="program" required value="${e(S.firewallManualProgram)}" placeholder="C:\\Program Files\\App\\app.exe" autocomplete="off"><small>Укажите файл только если приложения нет в списке запущенных.</small></label>`:`<label class="firewall-program-field">Запущенное приложение<select id="firewall-program" name="program" required ${hasApps?"":"disabled"}><option value="">${hasApps?"Выберите приложение":"Нет доступных приложений"}</option>${apps.map(app=>`<option value="${e(app.exe)}">${e(app.name)}${app.pid?` · PID ${e(app.pid)}`:""}</option>`).join("")}</select><small id="firewall-program-path">${hasApps?"V.E.R.A. подставит путь к .exe автоматически.":"Попробуйте обновить список процессов или укажите путь вручную."}</small></label>`,program=manual?S.firewallManualProgram:"";return `<section class="process-card firewall-layout"><div class="secondary-head"><div><small>WINDOWS FIREWALL</small><h2>Правила V.E.R.A.</h2><p>Изменения требуют запуска от имени администратора. Управляются только правила V.E.R.A.</p></div></div>${S.firewallNotice?`<p class="firewall-notice" role="status">${e(S.firewallNotice)}</p>`:""}<form id="firewall-form" class="firewall-form"><header class="firewall-create-head"><div><small>НОВОЕ ПРАВИЛО</small><h3>Выберите приложение и действие</h3></div><div class="firewall-create-actions">${manual?'<button type="button" class="row-action" data-firewall-file-picker>Выбрать файл…</button>':''}<button type="button" class="row-action" data-firewall-manual>${manual?"Выбрать запущенное":"Указать путь вручную"}</button></div></header><div class="firewall-core-fields">${programControl}<label>Действие<select id="firewall-action" name="action"><option value="block" selected>Заблокировать доступ</option><option value="allow">Разрешить доступ</option></select></label><button class="primary">Создать правило</button></div><p id="firewall-program-summary" class="firewall-summary" aria-live="polite">${e(firewallSummary(program,"block"))}</p><details class="firewall-advanced"><summary>Дополнительные параметры</summary><div><label>Название правила (необязательно)<input name="label" maxlength="80" placeholder="По умолчанию — имя приложения"></label><label>Направление<select name="direction"><option value="outbound">Исходящее</option><option value="inbound">Входящее</option></select></label><label>Протокол<select name="protocol"><option value="any">Любой</option><option value="tcp">TCP</option><option value="udp">UDP</option></select></label><label>Порты<input name="local_port" placeholder="any или 443, 80-90"></label><label>Удалённые IP<input name="remote_ip" placeholder="any или 8.8.8.8"></label><label>Профиль<select name="profile"><option value="any">Все сети</option><option value="private">Частная сеть</option><option value="public">Общедоступная сеть</option><option value="domain">Домен</option></select></label></div></details></form>${table(`<tr><th>ПРАВИЛО</th><th>ПРОГРАММА</th><th>НАПРАВЛЕНИЕ</th><th>ДЕЙСТВИЕ</th><th>СЕТЬ</th><th>СТАТУС</th><th></th></tr>`,S.firewall.map(r=>`<tr><td><b>${e(r.label)}</b><small>${e(r.protocol.toUpperCase())} · порт: ${e(r.local_port)} · IP: ${e(r.remote_ip)}</small></td><td><small>${e(r.program)}</small></td><td>${r.direction==="outbound"?"Исходящее":"Входящее"}</td><td><span class="badge ${r.action==="block"?"blocked":"verified"}">${r.action==="block"?"Блок":"Разрешить"}</span></td><td>${e(r.profile)}</td><td><span class="badge ${r.enabled?"verified":"neutral"}">${r.enabled?"Активно":"Выключено"}</span></td><td><button class="row-action" data-firewall-toggle="${e(r.id)}">${r.enabled?"Выключить":"Включить"}</button><button class="row-action" data-firewall-delete="${e(r.id)}">Удалить</button></td></tr>`).join(""),7)}</section>`}
function blocked(){return `<section class="process-card glass"><div class="secondary-head"><div><small>ПРАВИЛА</small><h2>Блокировки процессов</h2></div></div><div class="rule-list">${S.rules.map(r=>`<article class="rule-row"><div><b>${e(r.name)}</b><small>${e(r.exe_path||"Для любого пути")} · ${e(r.mode)} · завершено: ${r.kill_count}</small></div><span class="badge ${r.enabled?"verified":"neutral"}">${r.enabled?"Активно":"Отключено"}</span><button class="row-action" data-toggle="${e(r.name)}" data-exe="${e(r.exe_path)}">${r.enabled?"Выключить":"Включить"}</button><button class="row-action" data-delete="${e(r.name)}" data-exe="${e(r.exe_path)}">Удалить</button></article>`).join("")||empty("Правил пока нет","Добавьте правило на экране процессов.")}</div></section>`}
function startup(){return table(`<tr><th>НАЗВАНИЕ</th><th>ИСТОЧНИК</th><th>ПУТЬ</th><th>СТАТУС</th><th></th></tr>`,S.startup.map(x=>`<tr><td><b>${e(x.name)}</b></td><td>${e(x.source)}${x.needs_admin?" · admin":""}</td><td><small title="${e(x.target_path)}">${e(x.target_path)}</small></td><td><span class="badge ${x.status==="active"?"verified":"neutral"}">${x.status==="active"?"Активно":"Приостановлено"}</span></td><td><button class="row-action" title="${x.needs_admin?"Требуются права администратора":""}" data-startup="${encodeURIComponent(JSON.stringify(x))}" ${x.needs_admin?"disabled":""}>${x.status==="active"?"Приостановить":"Включить"}</button></td></tr>`).join(""),5)}
function assistantModelLabel(){let config=S.assistantSettings||{};return S.assistantModel||(config.provider==="groq"?config.groq_model||"openai/gpt-oss-20b":config.gemini_model||"Gemini")}
function assistantMessage(message){let isUser=message.role==="user",label=isUser?"Вы":"V.E.R.A.",copy=encodeURIComponent(message.text);return `<article class="chat-message ${isUser?"user":"assistant"}"><div class="chat-message-meta"><b>${label}</b><button type="button" class="chat-copy" data-copy="${copy}" title="Копировать сообщение">Копировать</button></div><p>${e(message.text)}</p></article>`}
function assistant(){let hasMessages=S.history.length>0;return `<section class="assistant-chat"><header class="assistant-chat-header"><div><small>AI ASSISTANT · ${e(assistantModelLabel())}</small><h2>Диалог с V.E.R.A.</h2><p>Помощник объясняет процессы и предлагает безопасные следующие шаги.</p></div><div class="assistant-chat-status ${S.assistantBusy?"thinking":""}"><span></span>${S.assistantBusy?"V.E.R.A. думает…":"Готова к вопросу"}</div><button id="new-chat" type="button" class="row-action" ${S.assistantBusy?"disabled":""}>Новый чат</button></header><div class="chat" id="chat-log" aria-live="polite">${hasMessages?S.history.map(assistantMessage).join(""):`<section class="chat-welcome"><div class="chat-welcome-mark" aria-hidden="true">✦</div><h3>Привет! Я V.E.R.A.</h3><p>Помогу понять, что делает процесс, оценить риск и выбрать безопасное действие.</p><div class="chat-suggestions"><button type="button" data-chat-prompt="Как проверить, безопасен ли процесс в Windows?">Как проверить процесс?</button><button type="button" data-chat-prompt="Какие признаки у подозрительного процесса?">Признаки угрозы</button><button type="button" data-chat-prompt="Как безопасно отключить программу из автозапуска?">Управление автозапуском</button></div></section>`}${S.assistantBusy?`<article class="chat-message assistant chat-loading"><div class="chat-message-meta"><b>V.E.R.A.</b></div><p><span></span><span></span><span></span> Анализирую вопрос…</p></article>`:""}</div>${S.assistantError?`<p class="chat-error" role="alert">${e(S.assistantError)}</p>`:""}<form id="assistant-chat-form" class="chat-composer"><textarea id="chat-input" rows="1" maxlength="6000" placeholder="Спросите V.E.R.A. о процессе или безопасности…" ${S.assistantBusy?"disabled":""}>${e(S.assistantDraft)}</textarea><button type="submit" class="primary" ${S.assistantBusy?"disabled":""}>${S.assistantBusy?"Думаю…":"Отправить"}</button><small>Enter — отправить · Shift + Enter — новая строка</small></form></section>`}
function settings(){let x=S.settings,provider=S.settingsDraft.provider||x.provider||"gemini",isGroq=provider==="groq",keyName=isGroq?"groq_api_key":"gemini_api_key",keySaved=isGroq?x.has_groq_api_key:x.has_gemini_api_key,keyField=`<div class="setting-control secret-control"><div class="key-input-wrap"><input id="${keyName}" name="${keyName}" type="password" autocomplete="off" placeholder="${keySaved?"Ключ сохранён — вставьте новый для замены":"Вставьте API-ключ"}"><button type="button" class="icon-button key-visibility" data-key-toggle="${keyName}" aria-label="Показать или скрыть ключ">◉</button></div><div class="key-actions"><span class="key-state ${keySaved?"saved":"missing"}">${keySaved?"✓ Ключ сохранён":"Ключ не сохранён"}</span>${keySaved?`<button type="button" class="text-action danger-text" data-key-clear="${keyName}">Удалить ключ</button>`:""}</div><small>Ключ шифруется Windows DPAPI, не возвращается в интерфейс и не попадает в обычный settings.json.</small></div>`,toggle=(name,checked)=>`<label class="switch"><input name="${name}" type="checkbox" ${checked?"checked":""}><span aria-hidden="true"></span></label>`,row=(title,description,control)=>`<div class="setting-row"><div><h3>${title}</h3><p>${description}</p></div>${control}</div>`,modelOptions=(choices,current)=>choices.map(([value,label])=>`<option value="${value}" ${current===value?"selected":""}>${label}</option>`).join("");return `<section class="settings-page"><form id="settings-form"><header class="settings-intro glass"><div><p class="eyebrow">V.E.R.A. · SYSTEM PREFERENCES</p><h2>Настройки</h2><p>Управляйте запуском, защитой и AI-помощником в одном месте.</p></div><button class="primary" type="submit">Сохранить изменения</button></header>${S.settingsNotice?`<p class="settings-notice ${S.settingsNoticeError?"error":""}" role="status" aria-live="polite">${e(S.settingsNotice)}</p>`:""}<div class="settings-grid"><section class="settings-section glass"><header><span>01</span><div><h2>Запуск и работа в фоне</h2><p>Как V.E.R.A. ведёт себя после входа в Windows и закрытия окна.</p></div></header>${row("Автозапуск с Windows","Запускает V.E.R.A. при входе в систему.",toggle("autostart",x.autostart))}${row("Сворачивать в трей","При закрытии окна приложение останется в системном трее.",toggle("minimize_to_tray",x.minimize_to_tray))}</section><section class="settings-section glass"><header><span>02</span><div><h2>Мониторинг процессов</h2><p>Настройте постоянную проверку и сообщения о важных действиях.</p></div></header>${row("Мониторинг и защита","Регулярно проверять процессы и применять созданные правила.",toggle("monitoring_enabled",x.monitoring_enabled))}${row("Интервал проверки","Как часто сканировать запущенные процессы.",`<label class="interval-control"><select name="scan_interval_sec" aria-label="Интервал проверки">${[[30,"30 сек"],[60,"1 мин"],[180,"3 мин"],[300,"5 мин"],[600,"10 мин"]].map(([value,label])=>`<option value="${value}" ${Number(x.scan_interval_sec)===value?"selected":""}>${label}</option>`).join("")}</select><span aria-hidden="true">⌄</span></label>`)}${row("Уведомления","Показывать системное уведомление при завершении процесса.",toggle("show_notifications",x.show_notifications))}</section><section class="settings-section settings-ai glass"><header><span>03</span><div><h2>AI-помощник</h2><p>Бесплатные планы имеют лимиты запросов. После сохранения можно проверить реальное подключение.</p></div></header>${row("AI-провайдер","Выберите бесплатную модель, подходящую для коротких ответов и описаний процессов.",`<label class="setting-control"><select id="settings-provider" name="provider"><option value="gemini" ${!isGroq?"selected":""}>Google Gemini</option><option value="groq" ${isGroq?"selected":""}>Groq</option></select><small>${isGroq?"Бесплатный план: лимиты 30 RPM / 1 000 RPD для выбранной модели.":"Gemini: бесплатный API-тариф с ограниченной квотой."}</small></label>`)}${isGroq?row("Модель Groq","Быстрая модель для V.E.R.A. и актуальная замена снятой Llama 3.3.",`<label class="setting-control"><select name="groq_model">${modelOptions([["openai/gpt-oss-20b","GPT-OSS 20B · быстрее"],["openai/gpt-oss-120b","GPT-OSS 120B · качественнее"]],x.groq_model||"openai/gpt-oss-20b")}</select><small>Доступна на бесплатном плане Groq с суточными лимитами.</small></label>`):row("Модель Gemini","Стабильные текстовые модели, доступные новым проектам на бесплатном тарифе.",`<label class="setting-control"><select name="gemini_model">${modelOptions([["gemini-3.5-flash-lite","Gemini 3.5 Flash-Lite · быстрее"],["gemini-3.8-flash","Gemini 3.8 Flash · мощнее"]],x.gemini_model||"gemini-3.5-flash-lite")}</select><small>Не используем устаревшие preview-ID по умолчанию.</small></label>`)}${row(isGroq?"Groq API-ключ":"Gemini API-ключ",isGroq?"Нужен для работы через Groq.":"Нужен для работы через Google AI Studio.",keyField)}${row("Проверка подключения","Отправит короткий запрос выбранному провайдеру с уже сохранённым ключом.",`<div class="setting-control"><button class="row-action" type="button" data-settings-test ${!keySaved||S.settingsTesting?"disabled":""}>${S.settingsTesting?"Проверяю…":"Проверить ключ"}</button><small>Сначала сохраните новый ключ, затем проверьте его.</small></div>`)}</section><section class="settings-section settings-about glass"><header><span>04</span><div><h2>О приложении</h2><p>Локальный помощник для контроля процессов Windows.</p></div></header><div class="about-details"><strong>V.E.R.A.</strong><span>Версия ${e(appVersion)}</span><p>Мониторинг, правила блокировки, сетевой обзор и AI-чат.</p></div></section></div><footer class="settings-footer"><button class="primary" type="submit">Сохранить изменения</button><span>Пустое поле ключа не изменяет сохранённый ключ.</span></footer></form></section>`}
function render(){S.signatureObserver?.disconnect();let [t,x]=P[S.page];$("#title").textContent=t;$("#eye").textContent=x;$("#view").innerHTML=({processes:process,network,firewall,blocked,startup,assistant,settings})[S.page]();document.querySelectorAll("[data-page]").forEach(b=>b.classList.toggle("active",b.dataset.page===S.page));observeVisibleProcesses()}
async function load(){try{if(S.page==="processes"){let snapshot=(await backendRequest("processes.snapshot")).data;S.processes=applySignatureStatuses(snapshot.processes);S.stats=snapshot.statistics}if(S.page==="network"){let ipRequest=backendRequest("network.public_ip").catch(err=>({data:{error:errorText(err)}}));S.network=(await backendRequest("network.list")).data;render();S.ip=(await ipRequest).data}if(S.page==="firewall")S.firewall=(await backendRequest("firewall.list")).data;if(S.page==="blocked")S.rules=(await backendRequest("rules.list")).data;if(S.page==="startup")S.startup=(await backendRequest("startup.list")).data;if(S.page==="settings")S.settings=(await backendRequest("settings.get")).data;$("#backend").textContent=isTauri()?"Backend подключён":"Browser preview"}catch(err){$("#backend").textContent="Backend недоступен";$("#view").innerHTML=workspacePanel(empty(S.page==="network"?"Ошибка Network Radar":"Ошибка",errorText(err)));return}render();if(S.page==="network"){clearInterval(S.networkTimer);S.networkTimer=setInterval(()=>load(),5000)}};async function go(page){clearInterval(S.networkTimer);S.page=page;S.q="";S.firewallNotice="";render();await load()}
document.addEventListener("click",async ev=>{let page=ev.target.closest("[data-page]")?.dataset.page;if(page)return go(page);if(ev.target.id==="go-settings")return go("settings");if(ev.target.id==="refresh"||ev.target.id==="ip")return load();let b=ev.target.closest("[data-rule]");if(b){await backendRequest(b.dataset.blocked==="true"?"rules.delete":"rules.upsert",{name:b.dataset.rule,exe_path:b.dataset.exe});return load()}b=ev.target.closest("[data-kill]");if(b){await backendRequest("process.terminate",{pid:Number(b.dataset.kill),name:b.dataset.name,exe_path:b.dataset.exe});return load()}b=ev.target.closest("[data-toggle]");if(b){await backendRequest("rules.toggle",{name:b.dataset.toggle,exe_path:b.dataset.exe});return load()}b=ev.target.closest("[data-delete]");if(b){await backendRequest("rules.delete",{name:b.dataset.delete,exe_path:b.dataset.exe});return load()}b=ev.target.closest("[data-firewall-toggle]");if(b){if(!window.confirm("Изменить состояние правила Windows Firewall?"))return;await backendRequest("firewall.toggle",{id:b.dataset.firewallToggle});return load()}b=ev.target.closest("[data-firewall-delete]");if(b){if(!window.confirm("Удалить это правило V.E.R.A. из Windows Firewall?"))return;await backendRequest("firewall.delete",{id:b.dataset.firewallDelete});return load()}b=ev.target.closest("[data-startup]");if(b){await backendRequest("startup.toggle",{item:JSON.parse(decodeURIComponent(b.dataset.startup))});return load()}b=ev.target.closest("[data-open]");if(b&&isTauri())return invoke("open_process_location",{path:b.dataset.open});b=ev.target.closest("[data-ai]");if(b){let oldText=b.textContent;b.disabled=true;b.textContent="Запрашиваю…";try{let r=await backendRequest("process.describe",{name:b.dataset.ai,exe_path:b.dataset.exe,security_status:b.dataset.security,force:b.dataset.aiForce==="true"});S.processes=S.processes.map(p=>p.name===b.dataset.ai&&p.exe===b.dataset.exe?{...p,description:r.data.description,description_status:r.data.status}:p);render()}catch(err){b.disabled=false;b.textContent=oldText;window.alert(`Не удалось получить описание: ${errorText(err)}`)}return}if(ev.target.id==="new"){S.history=[];return render()}b=ev.target.closest("[data-copy]");if(b)return navigator.clipboard.writeText(decodeURIComponent(b.dataset.copy));if(ev.target.id==="send"){let input=$("#chat-input"),message=input.value.trim();if(!message)return;S.history.push({role:"user",text:message});render();try{let r=await backendRequest("assistant.chat",{history:S.history.slice(0,-1),message});S.history.push({role:"model",text:r.data.text})}catch(err){S.history.push({role:"model",text:`Ошибка: ${err.message}`})}render()}});
document.addEventListener("input",ev=>{if(ev.target.id==="search"){S.q=ev.target.value;S.processVisibleCount=24;render();document.querySelector(".process-feed-scroll")?.scrollTo(0,0)}if(ev.target.id==="external"){S.external=ev.target.checked;render()}});document.addEventListener("submit",async ev=>{if(ev.target.id==="firewall-form"){ev.preventDefault();if(!window.confirm("Создать правило Windows Firewall с указанными ограничениями?"))return;try{let values=Object.fromEntries(new FormData(ev.target));await backendRequest("firewall.create",{values});S.firewallNotice="Правило создано.";await load()}catch(err){S.firewallNotice=`Ошибка: ${err.message}`;render()}return}if(ev.target.id!=="form")return;ev.preventDefault();let f=new FormData(ev.target),v=Object.fromEntries(f);["monitoring_enabled","autostart","minimize_to_tray","show_notifications"].forEach(k=>v[k]=f.has(k));v.scan_interval_sec=Number(v.scan_interval_sec);let saved=(await backendRequest("settings.set",{values:v})).data;await backendRequest("app_autostart.set",{enabled:saved.autostart});S.settings=saved;render()});

// Two policies existed in the legacy client.  Keep their controls and lists
// separate so a startup-only rule is never silently converted to a permanent one.
P.kill_on_launch=["Kill-on-Launch","V.E.R.A. · STARTUP-ONLY PROCESS BLOCKS"];
P.protection=["Защита приложений","V.E.R.A. · КОНФИДЕНЦИАЛЬНОСТЬ"];
const protection = mountProtection({page:()=>S.page, render:()=>render(), esc:e, icon:processIconSource});
P.heart=["Сердце","V.E.R.A. · AUTONOMOUS REASONING CORE"];
Object.assign(S,{processSort:"name",processSortDirection:"asc",processVisibleCount:24,processLoadObserver:null,heartPreview:false});

const PROCESS_PAGE_SIZE=24;
if (isTauri()) {
  mountWindowFrame($(".topbar"));
  mountDesktopGlass($("#view"));
}
const processSortLabels={name:"По имени",cpu_percent:"По нагрузке CPU",memory_mb:"По памяти",pid:"По PID",attention:"По уровню внимания"};

function processAttention(process){
  if(process.is_blocked||process.description_status==="dangerous")return 3;
  if(!process.exe||process.security_status==="unknown")return 2;
  if(process.security_status==="verified")return 0;
  return 1;
}

function processGroupKey(process){return `${String(process.name||"").toLowerCase()}\u0000${String(process.exe||"").toLowerCase()}`}
function groupedProcesses(){
  let groups=new Map();
  for(let process of S.processes){let key=processGroupKey(process);if(!groups.has(key))groups.set(key,[]);groups.get(key).push(process)}
  return [...groups.entries()].map(([key,processes])=>{
    let representative=[...processes].sort((a,b)=>Number(b.memory_mb||0)-Number(a.memory_mb||0))[0];
    let allVerified=processes.every(process=>process.security_status==="verified");
    let securityStatus=allVerified?"verified":processes.some(process=>process.security_status==="unknown")?"unknown":"unchecked";
    return {...representative,key,processes,count:processes.length,cpu_percent:processes.reduce((total,process)=>total+Number(process.cpu_percent||0),0),memory_mb:processes.reduce((total,process)=>total+Number(process.memory_mb||0),0),is_blocked:processes.some(process=>process.is_blocked),is_vera_process:processes.some(process=>process.is_vera_process),security_status:securityStatus,description_status:processes.some(process=>process.description_status==="dangerous")?"dangerous":representative.description_status};
  });
}
function sortedProcesses(){
  let query=S.q.trim().toLowerCase(),direction=S.processSortDirection==="desc"?-1:1;
  let rows=groupedProcesses().filter(group=>!query||group.processes.some(process=>`${process.name} ${process.exe} ${process.pid} ${process.description||""}`.toLowerCase().includes(query)));
  return rows.map((process,index)=>({process,index})).sort((left,right)=>{
    let a=left.process,b=right.process,result=0;
    if(S.processSort==="name")result=a.name.localeCompare(b.name,"ru",{sensitivity:"base"});
    else if(S.processSort==="attention")result=processAttention(a)-processAttention(b);
    else result=Number(a[S.processSort]||0)-Number(b[S.processSort]||0);
    return result===0?left.index-right.index:result*direction;
  }).map(entry=>entry.process);
}

function processCard(x){
  let isVera=Boolean(x.is_vera_process),permanent=x.block_mode==="permanent",launch=x.block_mode==="kill_on_launch",rulePath=x.block_rule_exe_path??x.exe,isGroup=x.count>1,expanded=S.expandedProcessGroups.has(x.key);
  let verified=x.security_status==="verified",attention=processAttention(x);
  let stateLabel=isVera?"Надёжное":permanent?"Блокируется":launch?"При запуске":verified?"Подпись проверена":x.exe?"Требует внимания":"Путь недоступен";
  let stateClass=isVera?"trusted":permanent?"blocked":verified?"verified":attention>1?"attention":"neutral";
  let description=isVera?`<p>${e(x.description)}</p>`:x.description?`<p>${e(x.description)}</p><button class="process-text-action" data-ai="${e(x.name)}" data-exe="${e(x.exe)}" data-security="${x.security_status}" data-ai-force="true">Обновить описание</button>`:`<p class="description-placeholder">Локального описания пока нет.</p><button class="process-text-action" data-ai="${e(x.name)}" data-exe="${e(x.exe)}" data-security="${x.security_status}">Узнать через AI</button>`;
  let instances=isGroup?`<button type="button" class="process-instance-toggle" data-process-group-toggle="${encodeURIComponent(x.key)}" aria-expanded="${expanded}"><span>${x.count} ${x.count===2||x.count===3||x.count===4?"экземпляра":"экземпляров"}</span><b>${expanded?"Скрыть список ↑":"Показать PID ↓"}</b></button>${expanded?`<div class="process-instances">${[...x.processes].sort((a,b)=>Number(b.memory_mb||0)-Number(a.memory_mb||0)).map(process=>`<div class="process-instance"><div class="process-instance-identity"><span aria-hidden="true">↳</span><div><b>PID ${process.pid}</b><small>${e(process.status||"—")}</small></div></div><div class="process-instance-stat"><small>CPU</small><b>${Number(process.cpu_percent).toFixed(1)}%</b></div><div class="process-instance-stat"><small>ПАМ</small><b>${Number(process.memory_mb).toFixed(0)} МБ</b></div>${process.is_vera_process?"":`<button type="button" class="process-instance-kill" data-kill="${process.pid}" data-name="${e(process.name)}" data-exe="${e(process.exe)}">Завершить</button>`}</div>`).join("")}</div>`:""}`:"";
  let terminate=isVera||isGroup?"":`<button class="tile-action danger-text" data-kill="${x.pid}" data-name="${e(x.name)}" data-exe="${e(x.exe)}">Завершить</button>`;
  let controls=isVera?"":`<button class="tile-action ${permanent?"active danger":""}" data-block-mode="permanent" data-rule-name="${e(x.name)}" data-exe="${e(rulePath)}" data-rule-active="${permanent}">${permanent?"Разблокировать":"Заблокировать"}</button><button class="tile-action ${launch?"active warm":""}" data-block-mode="kill_on_launch" data-rule-name="${e(x.name)}" data-exe="${e(rulePath)}" data-rule-active="${launch}">${launch?"Убрать при запуске":"Kill-on-Launch"}</button><button class="tile-action" data-firewall-process="${e(x.exe)}" data-firewall-process-name="${e(x.name)}">Запретить интернет</button>${protection.processAction(x)}${terminate}`;
  return `<article class="process-tile ${stateClass} ${isGroup?"process-stack":""}" data-process-row data-pid="${x.pid}"><header class="process-tile-head"><span class="process-app-icon"><img data-process-icon="${e(processIconKey(x))}" src="${processIconSource(x)}" alt="" aria-hidden="true"></span><span class="process-state-dot" aria-hidden="true"></span><div class="process-identity"><h3>${e(x.name||"System process")}</h3><p title="${e(x.exe||"Путь недоступен")}">${e(x.exe||"Путь недоступен")}</p></div><span class="badge ${stateClass}">${stateLabel}</span></header><div class="process-facts"><div><span>${isGroup?"Экземпляры":"PID"}</span><strong>${isGroup?x.count:x.pid}</strong></div><div><span>CPU</span><strong>${Number(x.cpu_percent).toFixed(1)}%</strong></div><div><span>Память</span><strong>${Number(x.memory_mb).toFixed(0)} МБ</strong></div><div><span>Состояние</span><strong>${isGroup?"Запущены":e(x.status||"—")}</strong></div></div>${instances}<div class="process-tile-description">${description}</div><div class="process-tile-actions">${controls}<button class="tile-action assistant-action" data-assistant-context="${e(x.name)}">Спросить V.E.R.A.</button></div></article>`;
}

function migratedProcess(){
  let all=sortedProcesses(),visible=all.slice(0,S.processVisibleCount),m=S.stats||{},hasMore=visible.length<all.length,totalInstances=all.reduce((total,group)=>total+group.count,0);
  let options=Object.entries(processSortLabels).map(([value,label])=>`<option value="${value}" ${S.processSort===value?"selected":""}>${label}</option>`).join("");
  const metrics = `<section class="metrics"><article class="metric glass"><div><small>ВСЕГО ПРОЦЕССОВ</small><strong>${m.total_processes??totalInstances}</strong><em>${all.length} приложений в списке</em></div></article><article class="metric glass"><div><small>АКТИВНЫЕ ПРАВИЛА</small><strong>${m.active_rules??0}</strong><em>Защита в реальном времени</em></div></article><article class="metric glass"><div><small>ЗА СЕССИЮ</small><strong>${m.session_terminated??0}</strong><em>Завершено автоматически</em></div></article></section>`;
  return metrics + workspacePanel(`<section class="process-board"><div class="process-controls"><label class="process-search"><span>Поиск</span><input id="search" value="${e(S.q)}" placeholder="Имя, PID, путь или описание"></label><label class="process-sort"><span>Сортировка</span><select id="process-sort">${options}</select></label><button id="process-sort-direction" class="sort-direction" title="Изменить направление сортировки">${S.processSortDirection==="asc"?"По возрастанию":"По убыванию"}</button><span class="process-count">Показано ${visible.length} из ${all.length} приложений</span></div><div class="process-feed-scroll"><div class="process-grid">${visible.map(processCard).join("")||empty("Процессы не найдены","Попробуйте изменить строку поиска.")}</div>${hasMore?`<div class="process-load-sentinel"><span></span>Загружаю следующую группу…</div>`:""}</div></section>`);
}

function observeProcessFeed(){
  S.processLoadObserver?.disconnect();
  if(S.page!=="processes")return;
  let sentinel=document.querySelector(".process-load-sentinel"),root=document.querySelector(".process-feed-scroll");
  if(!sentinel||!root)return;
  S.processLoadObserver=new IntersectionObserver(entries=>{if(!entries.some(entry=>entry.isIntersecting))return;S.processVisibleCount+=PROCESS_PAGE_SIZE;render()},{root,rootMargin:"240px 0px",threshold:.01});
  S.processLoadObserver.observe(sentinel);
}

function migratedBlocked(){
  let launch=S.page==="kill_on_launch",mode=launch?"kill_on_launch":"permanent",rules=S.rules.filter(rule=>(rule.mode||"permanent")===mode);
  let title=launch?"Kill-on-Launch":"Заблокированные процессы",description=launch?"Приложения из списка завершаются только при запуске V.E.R.A. После этого их можно открыть повторно — мониторинг их не трогает.":"Процессы из этого списка автоматически завершаются при обнаружении.";
  let enabled=rules.filter(rule=>rule.enabled).length;
  return `<section class="rule-workspace"><header class="rule-workspace-head"><div><small>ПРАВИЛА · ${launch?"СТАРТ ПРИЛОЖЕНИЯ":"ПОСТОЯННЫЙ КОНТРОЛЬ"}</small><h2>${title}</h2><p>${description}</p></div><div class="rule-summary"><strong>${rules.length}</strong><span>правил</span><em>${enabled} активно</em></div></header><div class="rule-card-list">${rules.map(r=>{let status=r.enabled?"Активно":"Отключено",desc=r.description||"Описание процесса ещё не добавлено.",killCount=Number(r.kill_count||0);return `<article class="rule-card ${r.enabled?"is-enabled":""} ${launch?"is-launch":""}"><header><span class="rule-card-mark" aria-hidden="true">${launch?"↗":"⊘"}</span><div><h3>${e(r.name)}</h3><p title="${e(r.exe_path||"Для любого пути")}">${e(r.exe_path||"Для любого пути")}</p></div><span class="rule-status ${r.enabled?"enabled":"paused"}">${status}</span></header><div class="rule-card-details"><span><b>Завершено</b>${killCount} раз</span><span><b>Область</b>${r.exe_path?"Точный путь":"Любой путь"}</span></div><p class="rule-card-description">${e(desc)}</p><footer><button class="row-action" data-toggle="${e(r.name)}" data-exe="${e(r.exe_path)}">${r.enabled?"Приостановить":"Включить"}</button><button class="row-action danger-text" data-delete="${e(r.name)}" data-exe="${e(r.exe_path)}">Удалить</button></footer></article>`}).join("")||empty("Правил пока нет",launch?"Добавьте Kill-on-Launch на экране процессов.":"Добавьте блокировку на экране процессов.")}</div></section>`
}

function heart(){
  let active=S.heartPreview;
  return `<section class="heart-screen ${active?"is-thinking":""}">
    <div class="heart-aurora" aria-hidden="true"></div>
    <div class="heart-grid" aria-hidden="true"></div>
    <div class="heart-copy">
      <div class="heart-kicker"><span></span> КЛЮЧЕВАЯ ФУНКЦИЯ · КОНЦЕПТ</div>
      <h2>Разум, который<br><em>остаётся рядом.</em></h2>
      <p>«Сердце» подключает выбранную LLM и запускает безопасный фоновый цикл reasoning: V.E.R.A. периодически осмысливает состояние системы, замечает важное и готовит рекомендации.</p>
      <div class="heart-actions">
        <button class="heart-demo" data-heart-demo>${active?"Остановить демонстрацию":"Показать, как это работает"}</button>
        <button class="heart-connect" disabled>Подключить LLM <span>СКОРО</span></button>
      </div>
      <div class="heart-promise"><span></span><p><b>Контроль остаётся у вас.</b> Реальные действия потребуют явного разрешения; фоновая модель только анализирует и предлагает.</p></div>
    </div>
    <div class="heart-reactor" aria-label="Визуализация reasoning-цикла">
      <div class="reactor-orbit orbit-one"><i></i><i></i><i></i></div>
      <div class="reactor-orbit orbit-two"><i></i><i></i></div>
      <div class="reactor-halo"></div>
      <div class="reactor-core"><div class="core-glyph"><span></span></div><small>${active?"THINKING":"DORMANT"}</small></div>
      <div class="reactor-scan"></div>
      <div class="heart-wave"><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i></div>
      <div class="reactor-caption"><span></span>${active?"Симуляция reasoning-цикла":"Ядро ожидает подключения модели"}</div>
    </div>
    <div class="heart-flow">
      <article class="${active?"active":""}"><span>01</span><div><b>Наблюдает</b><small>Сигналы системы и выбранный контекст</small></div><i></i></article>
      <article class="${active?"active delay-one":""}"><span>02</span><div><b>Осмысливает</b><small>Периодический reasoning без лишнего шума</small></div><i></i></article>
      <article class="${active?"active delay-two":""}"><span>03</span><div><b>Предлагает</b><small>Выводы и действия только под вашим контролем</small></div></article>
    </div>
    <div class="heart-specs glass">
      <div><span>MODEL LINK</span><strong>Не подключена</strong></div>
      <div><span>THOUGHT CYCLE</span><strong>Настраиваемый</strong></div>
      <div><span>LOCAL MEMORY</span><strong>Защищённая</strong></div>
      <div><span>GUARDRAILS</span><strong>Разрешения пользователя</strong></div>
    </div>
  </section>`;
}

function migratedRender() {
  S.signatureObserver?.disconnect();
  S.iconObserver?.disconnect();
  S.processLoadObserver?.disconnect();
  const oldScroll = S.page === "processes" ? document.querySelector(".process-feed-scroll")?.scrollTop || 0 : 0;
  const [title, eyebrow] = P[S.page];
  $("#title").textContent = title;
  $("#eye").textContent = eyebrow;
  const screens = {
    protection: protection.screen, network, firewall, blocked: migratedBlocked,
    kill_on_launch: migratedBlocked, heart, startup, assistant, settings,
  };
  $("#view").innerHTML = S.page === "processes" ? migratedProcess() : workspacePanel(screens[S.page]());
  document.querySelectorAll("[data-page]").forEach(b => b.classList.toggle("active", b.dataset.page === S.page));
  const feed = document.querySelector(".process-feed-scroll");
  if (feed) feed.scrollTop = oldScroll;
  const chatLog = $("#chat-log");
  if (chatLog) requestAnimationFrame(() => chatLog.scrollTop = chatLog.scrollHeight);
  observeVisibleProcesses();
  observeVisibleProcessIcons();
  observeProcessFeed();
}
function scheduleNetworkRefresh(){clearTimeout(S.networkTimer);if(S.page!=="network")return;S.networkTimer=setTimeout(()=>migratedLoad(),30000)}
async function migratedLoad(){
  const page=S.page;
  if(page==="network" && S.networkRequestId===S.loadGeneration)return;
  const requestId=++S.loadGeneration;
  if(page==="network")S.networkRequestId=requestId;
  try{
    if(page==="protection") await protection.load(()=>requestId===S.loadGeneration);
    if(page==="settings"){
      S.settingsLoading=true;
      syncSettingsSave();
      // A save can complete while a manual refresh is still in flight.
      const previous=S.settings;
      try{
        const {data}=await backendRequest("settings.get");
        if(requestId!==S.loadGeneration)return;
        if(S.settings===previous)S.settings=data;
      }catch(err){
        if(S.settings===previous)throw err;
      }
    }
    if(page==="processes"){let snapshot=(await backendRequest("processes.snapshot")).data;if(requestId!==S.loadGeneration)return;S.processes=applySignatureStatuses(snapshot.processes);S.stats=snapshot.statistics;S.processVisibleCount=PROCESS_PAGE_SIZE}if(page==="network"){let snapshot=(await backendRequest("network.snapshot")).data;if(requestId!==S.loadGeneration)return;S.network=snapshot.connections;S.ip=snapshot.public_ip}if(page==="firewall"){let [rules,apps]=await Promise.all([backendRequest("firewall.list"),backendRequest("processes.list")]);if(requestId!==S.loadGeneration)return;S.firewall=rules.data;S.firewallApps=apps.data}if(page==="blocked"||page==="kill_on_launch"){let rules=await backendRequest("rules.list");if(requestId!==S.loadGeneration)return;S.rules=rules.data}if(page==="startup"){let startup=await backendRequest("startup.list");if(requestId!==S.loadGeneration)return;S.startup=startup.data}if(page==="assistant"){let settings=await backendRequest("settings.get");if(requestId!==S.loadGeneration)return;S.assistantSettings=settings.data}if(requestId!==S.loadGeneration)return;$("#backend").textContent=isTauri()?"Backend подключён":"Browser preview"}catch(err){if(requestId!==S.loadGeneration)return;$("#backend").textContent="Backend недоступен";$("#view").innerHTML=workspacePanel(empty(page==="network"?"Ошибка Network Radar":"Ошибка",errorText(err)));return}finally{
    // A late response can release only its own request. Navigation
    // advances loadGeneration, so returning to Radar can start a new one.
    if(S.networkRequestId===requestId)S.networkRequestId=null;
    if(page==="settings" && requestId===S.loadGeneration)S.settingsLoading=false;
  }
  migratedRender();
  scheduleNetworkRefresh();
}
async function migratedGo(page){
  clearTimeout(S.networkTimer);
  if(S.page==="settings" && page!=="settings")resetSettingsDraft();
  S.page=page;S.q="";S.firewallNotice="";S.processVisibleCount=PROCESS_PAGE_SIZE;migratedRender();await migratedLoad()}
document.addEventListener("click",async ev=>{if(ev.target.id==="process-sort-direction"){S.processSortDirection=S.processSortDirection==="asc"?"desc":"asc";S.processVisibleCount=PROCESS_PAGE_SIZE;render();document.querySelector(".process-feed-scroll")?.scrollTo(0,0);return}let button=ev.target.closest("[data-block-mode]");if(!button)return;let action=button.dataset.ruleActive==="true"?"rules.delete":"rules.upsert";try{await backendRequest(action,{name:button.dataset.ruleName,mode:button.dataset.blockMode,exe_path:button.dataset.exe});await load()}catch(err){window.alert(errorText(err))}});
document.addEventListener("change",ev=>{if(ev.target.id!=="process-sort")return;S.processSort=ev.target.value;S.processVisibleCount=PROCESS_PAGE_SIZE;render();document.querySelector(".process-feed-scroll")?.scrollTo(0,0)});
document.addEventListener("click",ev=>{let toggle=ev.target.closest("[data-process-group-toggle]");if(!toggle)return;let key=decodeURIComponent(toggle.dataset.processGroupToggle);if(S.expandedProcessGroups.has(key))S.expandedProcessGroups.delete(key);else S.expandedProcessGroups.add(key);render()});
document.addEventListener("click",ev=>{let demo=ev.target.closest("[data-heart-demo]");if(!demo)return;S.heartPreview=!S.heartPreview;render()});
document.addEventListener("click",async ev=>{
  let newChat=ev.target.closest("#new-chat");
  if(newChat){S.history=[];S.assistantDraft="";S.assistantError="";S.assistantModel="";return render()}
  let suggestion=ev.target.closest("[data-chat-prompt]");
  if(suggestion){S.assistantDraft=suggestion.dataset.chatPrompt||"";render();$("#chat-input")?.focus();return}
  let context=ev.target.closest("[data-assistant-context]");
  if(!context)return;
  S.assistantDraft=`Что делает процесс ${context.dataset.assistantContext}? Стоит ли его блокировать?`;
  await go("assistant");
  $("#chat-input")?.focus();
});
document.addEventListener("keydown",ev=>{
  if(ev.target.id!=="chat-input"||ev.key!=="Enter"||ev.shiftKey||ev.isComposing)return;
  ev.preventDefault();
  ev.target.form?.requestSubmit();
});
document.addEventListener("submit",async ev=>{
  if(ev.target.id!=="assistant-chat-form")return;
  ev.preventDefault();
  if(S.assistantBusy)return;
  let message=$("#chat-input")?.value.trim()||"";
  if(!message)return;
  let history=S.history.slice();
  S.history.push({role:"user",text:message});
  S.assistantDraft="";
  S.assistantError="";
  S.assistantBusy=true;
  render();
  try{
    let response=await backendRequest("assistant.chat",{history,message});
    S.history.push({role:"model",text:response.data.text});
    S.assistantModel=response.data.model||S.assistantModel;
  }catch(err){
    S.assistantError=errorText(err);
  }finally{
    S.assistantBusy=false;
    render();
  }
});
document.addEventListener("change",ev=>{
  if(ev.target.id!=="settings-provider")return;
  S.settingsDraft.provider=ev.target.value;
  S.settingsNotice="";
  render();
});
document.addEventListener("click",ev=>{
  let clear=ev.target.closest("[data-key-clear]");
  if(clear){
    if(!window.confirm("Удалить сохранённый API-ключ? Его нельзя будет восстановить."))return;
    backendRequest("settings.set",{values:{clear_secrets:[clear.dataset.keyClear]}}).then(response=>{
      S.settings=response.data;S.settingsNotice="API-ключ удалён.";S.settingsNoticeError=false;render();
    }).catch(err=>{S.settingsNotice=errorText(err);S.settingsNoticeError=true;render()});
    return;
  }
  let test=ev.target.closest("[data-settings-test]");
  if(test){
    S.settingsTesting=true;S.settingsNotice="";render();
    backendRequest("settings.test_provider",{provider:S.settings.provider}).then(response=>{
      S.settingsNotice=`Подключение подтверждено: ${response.data.model}.`;S.settingsNoticeError=false;
    }).catch(err=>{S.settingsNotice=`Не удалось проверить ключ: ${errorText(err)}`;S.settingsNoticeError=true;
    }).finally(()=>{S.settingsTesting=false;render()});
    return;
  }
  let toggle=ev.target.closest("[data-key-toggle]");
  if(!toggle)return;
  let input=document.getElementById(toggle.dataset.keyToggle);
  if(!input)return;
  let visible=input.type==="text";
  input.type=visible?"password":"text";
  toggle.textContent=visible?"◉":"◌";
  toggle.setAttribute("aria-label",visible?"Показать ключ":"Скрыть ключ");
});
function syncSettingsSave(){
  for(const button of document.querySelectorAll('#settings-form button[type="submit"]')){
    button.disabled=Boolean(S.settingsLoading || S.settingsSaving);
    button.textContent=S.settingsSaving?"Сохранение…":S.settingsLoading?"Загрузка…":"Сохранить изменения";
  }
}
async function saveSettings(formElement){
  if(S.settingsLoading || S.settingsSaving || !formElement.isConnected)return false;
  let form=new FormData(formElement),values=Object.fromEntries(form);
  ["monitoring_enabled","autostart","minimize_to_tray","show_notifications","auto_download_updates"].forEach(key=>values[key]=form.has(key));
  values.scan_interval_sec=Number(values.scan_interval_sec);
  const draft=S.settingsDraft, submitted={...draft};
  S.settingsSaving=true;
  syncSettingsSave();
  try{
    const disabling = !values.autostart && S.settings.autostart;
    if (!values.autostart && !disabling) delete values.autostart;
    const save = async password => {
      const saved=(await backendRequest("settings.set",{values},password)).data;
      if (saved.autostart || disabling) await backendRequest("app_autostart.set",{enabled:saved.autostart},password);
      S.settings=saved;
    };
    if (disabling) {
      if (!await protection.authorize("autostart", save)) return false;
    } else await save();
    // The user can keep editing while the sidecar handles the previous save.
    if(S.settingsDraft===draft){
      for(const [field,value] of Object.entries(submitted)){
        if(draft[field]===value)delete draft[field];
      }
      S.settingsDirty=Object.keys(draft).length>0;
    }
    S.settingsNotice=S.settingsDirty?"Настройки сохранены. Новые правки ещё не сохранены.":"Настройки сохранены и применены.";
    S.settingsNoticeError=false;
  }catch(err){
    S.settingsNotice=errorText(err);
    S.settingsNoticeError=true;
  }finally{
    S.settingsSaving=false;
    syncSettingsSave();
  }
  if(S.page==="settings")render();
  return !S.settingsNoticeError && !S.settingsDirty;
}
document.addEventListener("submit",async ev=>{
  if(ev.target.id!=="settings-form")return;
  ev.preventDefault();
  await saveSettings(ev.target);
});
document.addEventListener("input",ev=>{
  const field=ev.target;
  if(field.name && field.closest("#settings-form")){
    S.settingsDirty=true;
    S.settingsDraft[field.name]=field.type==="checkbox"?field.checked:field.value;
  }
});

document.addEventListener("click",ev=>{let button=ev.target.closest("[data-firewall-manual]");if(!button)return;let input=$("#firewall-program");if(S.firewallProgramMode==="manual"&&input)S.firewallManualProgram=input.value;S.firewallProgramMode=S.firewallProgramMode==="manual"?"running":"manual";render()});
document.addEventListener("click",async ev=>{if(!ev.target.closest("[data-firewall-file-picker]"))return;if(!isTauri()){S.firewallNotice="Выбор файла доступен только в установленном приложении V.E.R.A.";render();return}try{let selected=await open({title:"Выберите приложение для правила Firewall",multiple:false,directory:false,filters:[{name:"Приложения Windows",extensions:["exe"]}]});if(!selected)return;S.firewallManualProgram=selected;S.firewallNotice="";render()}catch(err){S.firewallNotice=`Не удалось открыть выбор файла: ${errorText(err)}`;render()}});
document.addEventListener("change",ev=>{if(ev.target.id!=="firewall-program"&&ev.target.id!=="firewall-action")return;let program=$("#firewall-program")?.value||"",action=$("#firewall-action")?.value||"block",path=$("#firewall-program-path");if(S.firewallProgramMode==="manual")S.firewallManualProgram=program;if(path&&program)path.textContent=program;let summary=$("#firewall-program-summary");if(summary)summary.textContent=firewallSummary(program,action)});

process=migratedProcess;blocked=migratedBlocked;render=migratedRender;load=migratedLoad;go=migratedGo;
go("processes").then(async()=>{if(!isTauri())return;try{let x=(await backendRequest("settings.get")).data;if(x.autostart)await backendRequest("app_autostart.set",{enabled:true});startUpdateFlow(x)}catch{}});

let updateStartupStarted=false;
async function savePendingUpdate(version){
  let saved=(await backendRequest("settings.set",{values:{pending_update_version:version||""}})).data;
  S.settings={...S.settings,...saved};
}
async function downloadAndOfferUpdate(update, pending = false){
  try {
    await downloadUpdate(update);
    const restart = pending || window.confirm(`Обновление ${update.version} загружено. Перезапустить V.E.R.A. сейчас?`);
    if (restart) {
      const installed = await protection.authorize("update", async password => {
        await savePendingUpdate("");
        await installDownloadedUpdate(update, password);
      });
      if (installed) return;
    }
    await savePendingUpdate(update.version);
  } finally {
    await update.close().catch(()=>{});
  }
}
async function startUpdateFlow(settings){
  if(updateStartupStarted||!isTauri())return;
  updateStartupStarted=true;
  try{
    let result=await checkForUpdate();
    if(!result.available){if(settings.pending_update_version)await savePendingUpdate("");return}
    let update=result.update;
    if(settings.pending_update_version){
      await downloadAndOfferUpdate(update, true);
      return;
    }
    if(!settings.auto_download_updates){
      window.alert(`Доступно обновление V.E.R.A. ${update.version}. Откройте «Настройки», чтобы скачать его.`);
      await update.close();
      return;
    }
    await downloadAndOfferUpdate(update);
  }catch(error){
    // A background check must never prevent the main application from opening.
    console.warn("Не удалось проверить обновления",error);
  }
}

function addUpdateControl(){
  if(S.page!=="settings"||document.querySelector("#check-updates"))return;
  let details=document.querySelector(".settings-about .about-details");
  if(details){details.insertAdjacentHTML("beforeend",'<button id="check-updates" type="button" class="row-action">Проверить обновления</button>')}
  let grid=document.querySelector(".settings-grid");
  if(grid&&!document.querySelector("#auto-download-updates"))grid.insertAdjacentHTML("beforeend",`<section class="settings-section glass settings-updates"><header><span>05</span><div><h2>Обновления</h2><p>Выберите, как V.E.R.A. получает новые версии.</p></div></header><div class="setting-row"><div><h3>Автозагрузка обновлений</h3><p>Скачивать доступные обновления в фоне при запуске приложения.</p></div><label class="switch"><input id="auto-download-updates" name="auto_download_updates" type="checkbox" ${S.settings.auto_download_updates!==false?"checked":""}><span aria-hidden="true"></span></label></div></section>`);
}
const renderBeforeUpdateControl=migratedRender;
function resetSettingsDraft(){
  S.settingsDraft={};
  S.settingsDirty=false;
}
function restoreSettingsDraft(){
  const form=document.querySelector("#settings-form");
  if(!form)return;
  syncSettingsSave();
  for(const [name,value] of Object.entries(S.settingsDraft)){
    const field=form.elements.namedItem(name);
    if(!field)continue;
    if(field.type==="checkbox")field.checked=value;
    else field.value=value;
  }
}
migratedRender=function(){
  const input=document.activeElement;
  const restoreProtection=S.page==="protection" ? protection.captureView() : null;
  const search=input?.matches("#search, #firewall-rule-search")
    ? {id:input.id,start:input.selectionStart,end:input.selectionEnd,direction:input.selectionDirection} : null;
  renderBeforeUpdateControl();
  restoreProtection?.();
  addUpdateControl();
  if(S.page==="settings")restoreSettingsDraft();
  presets.drawStatus();
  if(search){
    const replacement=document.getElementById(search.id);
    replacement?.focus({preventScroll:true});
    replacement?.setSelectionRange(search.start,search.end,search.direction);
  }
};
const presets = mountPresets({
  page:()=>S.page,
  refresh:async()=>{
    S.settingsNotice="";
    resetSettingsDraft();
    S.firewallNotice="";
    await load();
  },
  async guard(){
    const form=document.querySelector("#settings-form");
    if(!form||!S.settingsDirty)return true;
    const prompt=document.createElement("dialog");
    prompt.className="ps-dialog";
    prompt.innerHTML='<form method="dialog" class="ps-sheet"><h3>Сохранить изменения настроек?</h3><p>В форме есть несохранённые правки.</p><div class="ps-actions"><button class="ps-main" value="save">Сохранить</button><button class="ps-secondary" value="discard">Отбросить</button><button class="ps-secondary" value="cancel">Отмена</button></div></form>';
    document.body.append(prompt);
    prompt.showModal();
    const action=await new Promise(resolve=>prompt.onclose=()=>resolve(prompt.returnValue));
    prompt.remove();
    if(action==="save")return saveSettings(form);
    if(action!=="discard")return false;
    resetSettingsDraft();
    await load();
    return true;
  }
});

// Firewall has a separate, deliberately explicit interaction model: selecting a
// process or preset only fills the form; netsh is never called until submission.
Object.assign(S,{firewallSelectedProgram:"",firewallPreset:"block-outbound",firewallDraft:{action:"block",direction:"outbound",protocol:"any",local_port:"any",remote_port:"any",remote_ip:"any",profile:"any",label:""},firewallAdvanced:false,firewallQuery:"",firewallStatusFilter:"all",firewallActionFilter:"all",firewallDirectionFilter:"all",firewallDuplicate:null});
const firewallPresetValues={"block-outbound":{action:"block",direction:"outbound",protocol:"any",local_port:"any",remote_port:"any",remote_ip:"any",profile:"any"},"allow-outbound":{action:"allow",direction:"outbound",protocol:"any",local_port:"any",remote_port:"any",remote_ip:"any",profile:"any"},inbound:{action:"block",direction:"inbound",protocol:"any",local_port:"any",remote_port:"any",remote_ip:"any",profile:"any"},custom:{action:"block",direction:"outbound",protocol:"any",local_port:"any",remote_port:"any",remote_ip:"any",profile:"any"}};
const firewallPresets=[["block-outbound","Запретить интернет","Приложение не сможет создавать исходящие соединения."],["allow-outbound","Разрешить интернет","Приложение сможет создавать исходящие соединения."],["inbound","Входящее правило","Настройте, как Windows принимает входящие подключения."],["custom","Настроить вручную","Откройте порты, адреса и профиль сети."]];
function firewallDraft(){return {...firewallPresetValues[S.firewallPreset]||firewallPresetValues["block-outbound"],...(S.firewallDraft||{})}}
function firewallAppLabel(program){let app=firewallApps().find(item=>item.exe===program);return app?.name||String(program||"").split(/[/\\\\]/).pop()||"Выбранное приложение"}
function firewallHumanSummary(program,values=firewallDraft()){if(!program)return "Выберите приложение — путь к .exe подставится автоматически.";let app=firewallAppLabel(program),way=values.direction==="inbound"?"входящие":"исходящие",decision=values.action==="allow"?"разрешены":"заблокированы",scope=values.profile&&values.profile!=="any"?` для профиля «${values.profile}»`:" во всех сетях";return `${app}: ${way} соединения будут ${decision}${scope}.`}
function firewallMatches(rule,values){return ["program","action","direction","protocol","local_port","remote_port","remote_ip","profile"].every(key=>String(rule[key]||"").toLowerCase()===String(values[key]||"").toLowerCase())}
function firewallFriendlyError(err){let message=errorText(err);if(/отменено|cancell?ed/i.test(message))return "Изменение не применено: запрос прав администратора был отменён.";return /администратор|access is denied|отказано в доступе|elevation/i.test(message)?"Не удалось получить права администратора. Подтвердите запрос Windows и повторите действие.":message}
function firewallScreen(){let apps=firewallApps(),hasApps=apps.length>0,manual=S.firewallProgramMode==="manual",draft=firewallDraft(),program=manual?S.firewallManualProgram:S.firewallSelectedProgram,visible=visibleFirewallRules(),programControl=manual?`<label class="firewall-program-field">Путь к .exe<input id="firewall-program" name="program" required value="${e(S.firewallManualProgram)}" placeholder="C:\\Program Files\\App\\app.exe" autocomplete="off"><small title="${e(S.firewallManualProgram)}">Укажите файл, только если приложения нет в списке запущенных.</small></label>`:`<label class="firewall-program-field">Запущенное приложение<select id="firewall-program" name="program" required ${hasApps?"":"disabled"}><option value="">${hasApps?"Выберите приложение":"Нет доступных приложений"}</option>${apps.map(app=>`<option value="${e(app.exe)}" ${app.exe===program?"selected":""}>${e(app.name)}${app.pid?` · PID ${e(app.pid)}`:""}</option>`).join("")}</select><small id="firewall-program-path" title="${e(program)}">${program||"V.E.R.A. подставит путь к .exe автоматически."}</small></label>`,duplicate=S.firewallDuplicate;return `<section class="process-card firewall-layout"><header class="secondary-head firewall-page-head"><div><small>WINDOWS FIREWALL</small><h2>Правила V.E.R.A.</h2><p>Для изменения Windows Firewall потребуются права администратора. V.E.R.A. управляет только собственными правилами.</p></div></header><p class="firewall-admin-hint" role="note">Изменения применяются только после явного нажатия «Создать правило».</p>${S.firewallNotice?`<p class="firewall-notice" role="status" aria-live="polite">${e(S.firewallNotice)}</p>`:""}<form id="firewall-form" class="firewall-form"><div class="firewall-preset-list" role="group" aria-label="Быстрые пресеты">${firewallPresets.map(([id,label,description])=>`<button type="button" class="firewall-preset ${S.firewallPreset===id?"selected":""}" data-firewall-preset="${id}" aria-pressed="${S.firewallPreset===id}"><b>${label}</b><small>${description}</small></button>`).join("")}</div><header class="firewall-create-head"><div><small>НОВОЕ ПРАВИЛО</small><h3>Выберите приложение и действие</h3></div><div class="firewall-create-actions">${manual?'<button type="button" class="row-action" data-firewall-file-picker>Выбрать файл…</button>':''}<button type="button" class="row-action" data-firewall-manual>${manual?"Выбрать запущенное":"Указать путь вручную"}</button></div></header><div class="firewall-core-fields">${programControl}<label>Действие<select id="firewall-action" name="action"><option value="block" ${draft.action==="block"?"selected":""}>Заблокировать доступ</option><option value="allow" ${draft.action==="allow"?"selected":""}>Разрешить доступ</option></select></label><button class="primary" type="submit">Создать правило</button></div><p id="firewall-program-summary" class="firewall-summary" aria-live="polite">${e(firewallHumanSummary(program,draft))}</p><button type="button" class="firewall-advanced-toggle" data-firewall-advanced aria-expanded="${S.firewallAdvanced}">Дополнительные параметры <span>${S.firewallAdvanced?"↑":"↓"}</span></button><div class="firewall-advanced ${S.firewallAdvanced?"is-open":""}" ${S.firewallAdvanced?"":"hidden"}><label>Название правила (необязательно)<input name="label" maxlength="80" value="${e(draft.label||"")}" placeholder="По умолчанию — имя приложения"></label><label>Направление<select name="direction"><option value="outbound" ${draft.direction==="outbound"?"selected":""}>Исходящее</option><option value="inbound" ${draft.direction==="inbound"?"selected":""}>Входящее</option></select></label><label>Протокол<select name="protocol"><option value="any" ${draft.protocol==="any"?"selected":""}>Любой</option><option value="tcp" ${draft.protocol==="tcp"?"selected":""}>TCP</option><option value="udp" ${draft.protocol==="udp"?"selected":""}>UDP</option></select></label><label>Порты<input name="local_port" value="${e(draft.local_port||"")}" placeholder="any или 443, 80-90"></label><label>Удалённые IP<input name="remote_ip" value="${e(draft.remote_ip||"")}" placeholder="any или 8.8.8.8"></label><label>Профиль<select name="profile"><option value="any" ${draft.profile==="any"?"selected":""}>Все сети</option><option value="private" ${draft.profile==="private"?"selected":""}>Частная сеть</option><option value="public" ${draft.profile==="public"?"selected":""}>Общедоступная сеть</option><option value="domain" ${draft.profile==="domain"?"selected":""}>Домен</option></select></label></div>${duplicate?`<aside class="firewall-duplicate" role="alert"><b>Похожее правило уже существует: ${e(duplicate.label)}.</b><span>Новое правило не создано.</span><div><button type="button" class="row-action" data-firewall-duplicate-focus="${e(duplicate.id)}">Показать правило</button><button type="button" class="row-action" data-firewall-update="${e(duplicate.id)}">Обновить существующее</button></div></aside>`:""}</form><section class="firewall-rules"><div class="firewall-rules-toolbar"><label class="search">⌕ <input id="firewall-rule-search" value="${e(S.firewallQuery)}" placeholder="Поиск по названию или пути"></label><div class="firewall-filter-list"><label>Статус<select data-firewall-filter="status"><option value="all">Все</option><option value="enabled" ${S.firewallStatusFilter==="enabled"?"selected":""}>Активные</option><option value="disabled" ${S.firewallStatusFilter==="disabled"?"selected":""}>Выключенные</option></select></label><label>Действие<select data-firewall-filter="action"><option value="all">Все</option><option value="block" ${S.firewallActionFilter==="block"?"selected":""}>Block</option><option value="allow" ${S.firewallActionFilter==="allow"?"selected":""}>Allow</option></select></label><label>Направление<select data-firewall-filter="direction"><option value="all">Все</option><option value="inbound" ${S.firewallDirectionFilter==="inbound"?"selected":""}>Входящие</option><option value="outbound" ${S.firewallDirectionFilter==="outbound"?"selected":""}>Исходящие</option></select></label></div></div>${visible.length?`<div class="firewall-table-wrap"><table class="firewall-table"><thead><tr><th>ПРАВИЛО</th><th>ПРОГРАММА</th><th>НАПРАВЛЕНИЕ</th><th>ДЕЙСТВИЕ</th><th>СЕТЬ</th><th>СТАТУС</th><th>УПРАВЛЕНИЕ</th></tr></thead><tbody>${visible.map(r=>`<tr data-firewall-rule-id="${e(r.id)}" tabindex="-1"><td data-label="Правило"><b>${e(r.label)}</b><small>${e(r.protocol.toUpperCase())} · порт: ${e(r.local_port)} · IP: ${e(r.remote_ip)}</small></td><td data-label="Программа"><small title="${e(r.program)}">${e(r.program)}</small></td><td data-label="Направление">${r.direction==="outbound"?"Исходящее":"Входящее"}</td><td data-label="Действие"><span class="badge ${r.action==="block"?"blocked":"verified"}">${r.action==="block"?"Блок":"Разрешить"}</span></td><td data-label="Сеть">${e(r.profile)}</td><td data-label="Статус"><span class="badge ${r.enabled?"verified":"neutral"}">${r.enabled?"Активно":"Выключено"}</span></td><td data-label="Управление"><div class="firewall-row-actions"><button class="row-action" data-firewall-toggle="${e(r.id)}">${r.enabled?"Выключить":"Включить"}</button><button class="row-action danger-text" data-firewall-delete="${e(r.id)}">Удалить</button></div></td></tr>`).join("")}</tbody></table></div>`:empty(S.firewall.length?"Ничего не найдено":"Правил пока нет",S.firewall.length?"Измените запрос или фильтры.":"Выберите приложение и создайте первое правило.")}</section></section>`}
function syncFirewallDraft(form){let values=Object.fromEntries(new FormData(form));S.firewallDraft={...firewallDraft(),...values};if(S.firewallProgramMode==="manual")S.firewallManualProgram=values.program||"";else S.firewallSelectedProgram=values.program||"";return values}
function refreshFirewallSummary(form){let values=syncFirewallDraft(form),summary=document.querySelector("#firewall-program-summary");if(summary)summary.textContent=firewallHumanSummary(values.program,values);let path=document.querySelector("#firewall-program-path");if(path&&values.program){path.textContent=values.program;path.title=values.program}}
document.addEventListener("click",async ev=>{let processButton=ev.target.closest("[data-firewall-process]"),manual=ev.target.closest("[data-firewall-manual]"),picker=ev.target.closest("[data-firewall-file-picker]"),preset=ev.target.closest("[data-firewall-preset]"),advanced=ev.target.closest("[data-firewall-advanced]"),toggle=ev.target.closest("[data-firewall-toggle]"),remove=ev.target.closest("[data-firewall-delete]"),focus=ev.target.closest("[data-firewall-duplicate-focus]"),update=ev.target.closest("[data-firewall-update]");if(!(processButton||manual||picker||preset||advanced||toggle||remove||focus||update))return;ev.preventDefault();ev.stopImmediatePropagation();if(processButton){S.firewallProgramMode="running";S.firewallSelectedProgram=processButton.dataset.firewallProcess||"";S.firewallPreset="block-outbound";S.firewallDraft={...firewallPresetValues["block-outbound"]};S.firewallNotice=`${processButton.dataset.firewallProcessName||"Приложение"} выбрано. Проверьте правило и подтвердите создание.`;return go("firewall")}if(manual){let input=$("#firewall-program");if(S.firewallProgramMode==="manual")S.firewallManualProgram=input?.value||S.firewallManualProgram;else S.firewallSelectedProgram=input?.value||S.firewallSelectedProgram;S.firewallProgramMode=S.firewallProgramMode==="manual"?"running":"manual";return render()}if(picker){if(!isTauri()){S.firewallNotice="Выбор файла доступен только в установленном приложении V.E.R.A.";return render()}try{let selected=await open({title:"Выберите приложение для правила Firewall",multiple:false,directory:false,filters:[{name:"Приложения Windows",extensions:["exe"]}]});if(selected){S.firewallManualProgram=selected;S.firewallNotice="";render()}}catch(err){S.firewallNotice=`Не удалось открыть выбор файла: ${firewallFriendlyError(err)}`;render()}return}if(preset){S.firewallPreset=preset.dataset.firewallPreset;S.firewallDraft={...firewallPresetValues[S.firewallPreset],label:S.firewallDraft?.label||""};S.firewallAdvanced=S.firewallPreset==="custom";S.firewallDuplicate=null;return render()}if(advanced){S.firewallAdvanced=!S.firewallAdvanced;return render()}if(focus){let row=document.querySelector(`[data-firewall-rule-id="${focus.dataset.firewallDuplicateFocus}"]`);row?.focus();row?.scrollIntoView({block:"center",behavior:"smooth"});return}if(toggle){if(!window.confirm("Изменить состояние правила Windows Firewall?"))return;try{await backendRequest("firewall.toggle",{id:toggle.dataset.firewallToggle});S.firewallNotice="Состояние правила изменено.";await load()}catch(err){S.firewallNotice=firewallFriendlyError(err);render()}return}if(remove){if(!window.confirm("Удалить это правило V.E.R.A. из Windows Firewall?"))return;try{await backendRequest("firewall.delete",{id:remove.dataset.firewallDelete});S.firewallNotice="Правило удалено.";await load()}catch(err){S.firewallNotice=firewallFriendlyError(err);render()}return}if(update){let form=document.querySelector("#firewall-form"),values=syncFirewallDraft(form);if(!window.confirm("Обновить существующее правило Windows Firewall?"))return;try{await backendRequest("firewall.update",{id:update.dataset.firewallUpdate,values});S.firewallDuplicate=null;S.firewallNotice="Существующее правило обновлено.";await load()}catch(err){S.firewallNotice=firewallFriendlyError(err);render()}}},true);
document.addEventListener("input",ev=>{if(ev.target.id==="firewall-rule-search"){ev.stopImmediatePropagation();S.firewallQuery=ev.target.value;render();return}if(ev.target.closest("#firewall-form")){ev.stopImmediatePropagation();refreshFirewallSummary(ev.target.form)}},true);
document.addEventListener("change",ev=>{let filter=ev.target.dataset.firewallFilter;if(filter){ev.stopImmediatePropagation();S[`firewall${filter[0].toUpperCase()+filter.slice(1)}Filter`]=ev.target.value;render();return}if(ev.target.closest("#firewall-form")){ev.stopImmediatePropagation();refreshFirewallSummary(ev.target.form)}},true);
firewall=firewallScreen;

// A local port is usually ephemeral for an outbound connection.  Keep both
// endpoints visible so a rule for HTTPS, for example, can correctly target
// remote port 443 instead of an arbitrary client-side port.
const firewallScreenWithRemotePorts=firewallScreen;
function visibleFirewallRules(){
  const query=S.firewallQuery.trim().toLowerCase();
  return S.firewall.filter(rule=>{
    const searchable=(rule.label+" "+rule.program).toLowerCase();
    return (!query || searchable.includes(query))
      && (S.firewallStatusFilter==="all" || rule.enabled===(S.firewallStatusFilter==="enabled"))
      && (S.firewallActionFilter==="all" || rule.action===S.firewallActionFilter)
      && (S.firewallDirectionFilter==="all" || rule.direction===S.firewallDirectionFilter);
  });
}
firewallScreen=function(){let draft=firewallDraft(),visible=visibleFirewallRules(),ruleIndex=0;return firewallScreenWithRemotePorts().replace(/<label>Порты(<input name="local_port" value="[^"]*" placeholder="any или 443, 80-90"><\/label>)/,`<label>Локальные порты$1<label>Удалённые порты<input name="remote_port" value="${e(draft.remote_port||"any")}" placeholder="any или 443, 80-90"></label>`).replace(/ · порт: ([^·<]*) · IP:/g,(_match,localPort)=>{let rule=visible[ruleIndex++]||{};return ` · лок. порт: ${localPort} · удал. порт: ${e(rule.remote_port||"any")} · IP:`}).replace("Для изменения Windows Firewall потребуются права администратора.","При изменении Windows Firewall V.E.R.A. покажет системный запрос прав администратора.")}
firewall=firewallScreen;
document.addEventListener("submit",async ev=>{if(ev.target.id!=="firewall-form")return;ev.preventDefault();ev.stopImmediatePropagation();let values=syncFirewallDraft(ev.target);if(!values.program){S.firewallNotice="Сначала выберите приложение или укажите путь к .exe.";return render()}let duplicate=S.firewall.find(rule=>firewallMatches(rule,values));if(duplicate){S.firewallDuplicate=duplicate;S.firewallNotice="";return render()}if(!window.confirm("Создать правило Windows Firewall с указанными ограничениями?"))return;try{await backendRequest("firewall.create",{values});S.firewallDuplicate=null;S.firewallNotice="Правило создано.";await load()}catch(err){S.firewallNotice=firewallFriendlyError(err);render()}},true);
render=migratedRender;
document.addEventListener("click",async event=>{
  if(event.target.id!=="check-updates")return;
  let button=event.target;
  if(!isTauri()){S.settingsNotice="Проверка обновлений доступна только в установленном приложении.";S.settingsNoticeError=false;render();return}
  button.disabled=true;
  button.textContent="Проверяю…";
  try{
    let result=await checkForUpdate();
    if(!result.available){S.settingsNotice="Установлена актуальная версия V.E.R.A.";S.settingsNoticeError=false;render();return}
    let update=result.update;
    let confirmed=window.confirm(`Доступна версия ${update.version}. Скачать её сейчас?`);
    if(!confirmed){await update.close();S.settingsNotice="Обновление не загружено.";S.settingsNoticeError=false;render();return}
    S.settingsNotice=`Скачиваю обновление ${update.version}…`;
    S.settingsNoticeError=false;
    render();
    await downloadAndOfferUpdate(update);
    S.settingsNotice=`Обновление ${update.version} загружено. При следующем запуске V.E.R.A. предложит установку.`;
    S.settingsNoticeError=false;
    render();
  }catch(error){S.settingsNotice=`Не удалось обновить приложение: ${errorText(error)}`;S.settingsNoticeError=true;render()}
});
