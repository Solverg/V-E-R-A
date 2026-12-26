import { invoke, isTauri as isTauriRuntime } from "@tauri-apps/api/core";
import { previewBackend } from "./demo-presets.js";

const demoProcesses = [
  { pid: 1004, name: "vera-desktop.exe", cpu_percent: 0.8, memory_mb: 112.4, status: "running", is_blocked: false, block_mode: "", security_status: "verified", is_vera_process: true, exe: "C:\\Program Files\\V.E.R.A.\\vera-desktop.exe", description: "V.E.R.A. — доверенный компонент приложения, который обеспечивает защиту и управление процессами.", description_status: "verified" },
  { pid: 1012, name: "explorer.exe", cpu_percent: 1.2, memory_mb: 164.8, status: "running", is_blocked: false, block_mode: "", security_status: "verified", exe: "C:\\Windows\\explorer.exe", description: "Отвечает за рабочий стол, панель задач и окна Проводника Windows.", description_status: "verified" },
  { pid: 9420, name: "chrome.exe", cpu_percent: 4.6, memory_mb: 492.7, status: "running", is_blocked: false, block_mode: "", security_status: "verified", exe: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", description: "Обеспечивает работу вкладок и фоновых компонентов браузера.", description_status: "verified" },
  { pid: 11804, name: "discord.exe", cpu_percent: 0.3, memory_mb: 238.4, status: "sleeping", is_blocked: true, block_mode: "permanent", security_status: "unknown", exe: "C:\\Users\\User\\AppData\\Local\\Discord\\discord.exe" },
];

let demoBlockRules = [
  { name: "discord.exe", exe_path: "C:\\Users\\User\\AppData\\Local\\Discord\\discord.exe", mode: "permanent", enabled: true, kill_count: 3, description: "Правило для демонстрации постоянного контроля." },
  { name: "Updater.exe", exe_path: "C:\\Apps\\Updater.exe", mode: "kill_on_launch", enabled: true, kill_count: 6, description: "Завершается только при запуске V.E.R.A." },
];

function demoRuleKey(name, exePath = "") {
  return `${String(name || "").trim().toLowerCase()}|${String(exePath || "").trim().toLowerCase()}`;
}

function syncDemoProcessRule(rule, enabled) {
  demoProcesses.forEach(process => {
    if (demoRuleKey(process.name, process.exe) !== demoRuleKey(rule.name, rule.exe_path)) return;
    process.is_blocked = enabled;
    process.block_mode = enabled ? rule.mode : "";
    process.block_rule_exe_path = enabled ? rule.exe_path : null;
  });
}

function demoProcessStatistics() {
  return {
    total_processes: demoProcesses.length,
    active_rules: demoBlockRules.filter(rule => rule.enabled).length,
    active_blocked_processes: demoProcesses.filter(process => process.is_blocked).length,
    session_terminated: 0,
  };
}
let demoFirewallRules = [
  { id: "demo-chrome", label: "Chrome: без интернета", program: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", action: "block", direction: "outbound", protocol: "any", local_port: "any", remote_ip: "any", profile: "any", enabled: true },
  { id: "demo-discord", label: "Discord: разрешить интернет", program: "C:\\Users\\User\\AppData\\Local\\Discord\\discord.exe", action: "allow", direction: "outbound", protocol: "tcp", local_port: "any", remote_ip: "any", profile: "private", enabled: false },
  { id: "demo-long", label: "Входящие для корпоративного агента", program: "C:\\Program Files\\V.E.R.A. Enterprise\\Network Components\\Very Long Folder Name\\agent-service.exe", action: "block", direction: "inbound", protocol: "tcp", local_port: "443", remote_ip: "203.0.113.42", profile: "domain", enabled: true },
];
// The preview also demonstrates the stacked-card treatment used for
// multi-process applications in the Tauri runtime.
demoProcesses.push(
  { ...demoProcesses[1], pid: 9421, cpu_percent: 1.8, memory_mb: 186.2, status: "running", description: "" },
  { ...demoProcesses[1], pid: 9422, cpu_percent: 0.7, memory_mb: 121.5, status: "sleeping", description: "" },
);

const demoProcessNames = ["RuntimeBroker.exe", "SearchHost.exe", "TextInputHost.exe", "ShellExperienceHost.exe", "svchost.exe", "audiodg.exe", "dwm.exe", "ctfmon.exe", "OneDrive.exe", "SecurityHealthSystray.exe", "WidgetService.exe", "PhoneExperienceHost.exe", "msedgewebview2.exe", "conhost.exe", "taskhostw.exe", "sihost.exe", "spoolsv.exe", "WmiPrvSE.exe", "StartMenuExperienceHost.exe", "ApplicationFrameHost.exe", "dllhost.exe", "fontdrvhost.exe", "smartscreen.exe", "SystemSettings.exe", "notepad.exe", "powershell.exe", "OpenConsole.exe"];
demoProcesses.push(...demoProcessNames.map((name, index) => ({
  pid: 13000 + index * 37,
  name,
  cpu_percent: Number(((index * 1.7) % 8).toFixed(1)),
  memory_mb: 24 + (index * 19) % 210,
  status: index % 4 === 0 ? "sleeping" : "running",
  is_blocked: false,
  block_mode: "",
  security_status: index % 6 === 0 ? "unknown" : "verified",
  exe: `C:\\Windows\\System32\\${name}`,
  description: index % 3 === 0 ? "Системный компонент Windows, выполняющий фоновую задачу операционной системы." : "",
  description_status: index % 3 === 0 ? "verified" : "unknown",
})));

// Tauri 2 deliberately exposes this as a public API.  Checking the internal
// bridge is not reliable in release WebViews and can silently select demo data.
const isTauri = () => isTauriRuntime();

async function requestDemo(action, payload = {}) {
  if (action === "health") return { ok: true, data: { service: "demo" } };
  if (action === "processes.list") return { ok: true, data: demoProcesses };
  if (action === "processes.snapshot") return { ok: true, data: { processes: demoProcesses, statistics: demoProcessStatistics() } };
  if (action === "processes.verify_signatures") return { ok: true, data: (payload.processes || []).map(({ pid, exe }) => ({ pid, exe, security_status: "verified" })) };
  if (action === "processes.icons") return { ok: true, data: (payload.processes || []).map(({ pid, exe }) => ({ pid, exe, icon: "" })) };
  if (action === "rules.list") return { ok: true, data: demoBlockRules };
  if (action === "rules.upsert") {
    const name = String(payload.name || "").trim(), exePath = String(payload.exe_path || ""), mode = payload.mode === "kill_on_launch" ? "kill_on_launch" : "permanent";
    if (!name) throw new Error("У правила должно быть имя процесса.");
    const key = demoRuleKey(name, exePath), existing = demoBlockRules.find(rule => demoRuleKey(rule.name, rule.exe_path) === key);
    const rule = { ...(existing || { name, exe_path: exePath, kill_count: 0 }), mode, enabled: true };
    demoBlockRules = [...demoBlockRules.filter(item => demoRuleKey(item.name, item.exe_path) !== key), rule];
    syncDemoProcessRule(rule, true);
    return { ok: true, data: rule };
  }
  if (action === "rules.toggle") {
    const key = demoRuleKey(payload.name, payload.exe_path), rule = demoBlockRules.find(item => demoRuleKey(item.name, item.exe_path) === key);
    if (!rule) throw new Error("Правило не найдено.");
    rule.enabled = !rule.enabled;
    syncDemoProcessRule(rule, rule.enabled);
    return { ok: true, data: rule };
  }
  if (action === "rules.delete") {
    const key = demoRuleKey(payload.name, payload.exe_path), rule = demoBlockRules.find(item => demoRuleKey(item.name, item.exe_path) === key);
    if (!rule) return { ok: true, data: false };
    demoBlockRules = demoBlockRules.filter(item => demoRuleKey(item.name, item.exe_path) !== key);
    syncDemoProcessRule(rule, false);
    return { ok: true, data: true };
  }
  if (action === "processes.statistics") return { ok: true, data: demoProcessStatistics() };
  if (action === "network.list") return { ok: true, data: [] };
  if (action === "network.public_ip") return { ok: true, data: { ip: "203.0.113.42", country_code: "GE", country_name: "Грузия", city: "Тбилиси", provider: "V.E.R.A. Preview", asn: "AS64500" } };
  if (action === "network.snapshot") return { ok: true, data: { connections: [], public_ip: { ip: "203.0.113.42", country_code: "GE", country_name: "Грузия", city: "Тбилиси", provider: "V.E.R.A. Preview", asn: "AS64500" } } };
  if (action === "firewall.list") return { ok: true, data: demoFirewallRules };
  if (action === "firewall.create") {
    const values = payload.values || {}, program = String(values.program || ""), fileName = program.split(/[/\\\\]/).pop() || "Приложение";
    const rule = { id: `demo-${Date.now()}`, label: String(values.label || fileName.replace(/\.exe$/i, "")), program, action: values.action === "allow" ? "allow" : "block", direction: values.direction === "inbound" ? "inbound" : "outbound", protocol: ["tcp", "udp"].includes(values.protocol) ? values.protocol : "any", local_port: String(values.local_port || "any"), remote_ip: String(values.remote_ip || "any"), profile: ["domain", "private", "public"].includes(values.profile) ? values.profile : "any", enabled: true };
    demoFirewallRules = [...demoFirewallRules, rule];
    return { ok: true, data: rule };
  }
  if (action === "firewall.update") {
    const values = payload.values || {}, id = String(payload.id || ""), existing = demoFirewallRules.find(rule => rule.id === id);
    if (!existing) throw new Error("Правило Firewall не найдено.");
    const fileName = String(values.program || existing.program).split(/[/\\\\]/).pop() || "Приложение";
    const rule = { ...existing, label: String(values.label || fileName.replace(/\.exe$/i, "")), program: String(values.program || existing.program), action: values.action === "allow" ? "allow" : "block", direction: values.direction === "inbound" ? "inbound" : "outbound", protocol: ["tcp", "udp"].includes(values.protocol) ? values.protocol : "any", local_port: String(values.local_port || "any"), remote_ip: String(values.remote_ip || "any"), profile: ["domain", "private", "public"].includes(values.profile) ? values.profile : "any" };
    demoFirewallRules = demoFirewallRules.map(item => item.id === id ? rule : item);
    return { ok: true, data: rule };
  }
  if (action === "firewall.toggle") { demoFirewallRules = demoFirewallRules.map(rule => rule.id === payload.id ? { ...rule, enabled: !rule.enabled } : rule); return { ok: true, data: demoFirewallRules.find(rule => rule.id === payload.id) }; }
  if (action === "firewall.delete") { demoFirewallRules = demoFirewallRules.filter(rule => rule.id !== payload.id); return { ok: true, data: true }; }
  if (action === "startup.list") return { ok: true, data: demoStartup };
  if (action === "settings.get" || action === "settings.set") {
    for(const k of Object.keys(demoSettings))if(k in (payload.values||{}))demoSettings[k]=payload.values[k];
    return {ok:true,data:{...demoSettings}};
  }
  if (action === "process.describe") return { ok: true, data: { description: "Описание доступно в Tauri-приложении.", status: "unknown" } };
  if (action === "assistant.chat") return { ok: true, data: { text: "AI-доступен в Tauri-приложении после настройки ключа.", model: "preview" } };
  return { ok: true, data: true };
}

let demoStartup = [
    { name: "OneDrive", source: "HKCU", target_path: "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe", status: "active", raw_key: "OneDrive", needs_admin: false },
    { name: "Game Launcher", source: "FOLDER_USER", target_path: "C:\\Apps\\Game Launcher\\launcher.exe", status: "paused", raw_key: "C:\\Startup\\Game Launcher.lnk.disabled", needs_admin: false },
    { name: "System maintenance", source: "TASK_SCHEDULER", target_path: "C:\\Windows\\System32\\maintenance.exe", status: "active", raw_key: "\\System maintenance", needs_admin: true },
];
const demoSettings = { provider:"gemini", gemini_model:"gemini-3.1-flash-preview",scan_interval_sec:30,monitoring_enabled:false,autostart:false,minimize_to_tray:true,show_notifications:true,auto_download_updates:true,pending_update_version:"" };
let preview;
function initPreview(){
  return previewBackend({
    permanent:demoBlockRules.filter(r=>r.mode==="permanent"),
    kill_on_launch:demoBlockRules.filter(r=>r.mode==="kill_on_launch"),
    firewall:structuredClone(demoFirewallRules),
    startup:demoStartup.map(r=>({id:r.raw_key,name:r.name,source:r.source,enabled:r.status==="active"})),
    monitoring:{monitoring_enabled:false,scan_interval_sec:30,show_notifications:true}
  },current=>{
    demoBlockRules.forEach(rule=>syncDemoProcessRule(rule,false));
    demoBlockRules=["permanent","kill_on_launch"].flatMap(mode=>current[mode].map(r=>({...r,mode})));
    demoBlockRules.forEach(rule=>syncDemoProcessRule(rule,rule.enabled));
    demoFirewallRules=structuredClone(current.firewall);
    demoStartup=demoStartup.map(row=>({...row,status:current.startup.find(r=>r.id===row.raw_key)?.enabled?"active":"paused"}));
    Object.assign(demoSettings,current.monitoring);
  });
}

export async function backendRequest(action, payload = {}, password) {
  if (!isTauri()) {
    preview??=initPreview();
    if(action.startsWith("presets."))return {ok:true,data:preview.presets(action,payload)};
    const response=await requestDemo(action,payload);
    if(/^(rules|firewall|startup|settings)\.(create|upsert|toggle|set|delete|update)$/.test(action))
      preview.record(action,response.data,demoBlockRules,demoFirewallRules,payload);
    return response;
  }
  const request = JSON.stringify({ action, ...payload });
  const result = await invoke("backend_request", { request, password });
  const response = JSON.parse(result);
  if (!response.ok) throw new Error(response.error || "Backend вернул ошибку.");
  return response;
}

export { isTauri };
