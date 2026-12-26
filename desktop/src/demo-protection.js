// Browser preview only. This state disappears on reload and controls no windows.
let verifier;
const salt = crypto.getRandomValues(new Uint8Array(16));
async function derive(value) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(value), "PBKDF2", false, ["deriveBits"]);
  const bytes = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 600000 }, key, 256);
  return new Uint8Array(bytes).join(",");
}

export async function demoProtection(state, action, path, {password, newPassword, minutes}) {
  const data = structuredClone(state);
  if (data.configured && action !== "lock" && verifier !== await derive(password)) throw Error("Неверный пароль.");
  if (action === "disable" && data.apps.some(p => p.launchLocked)) throw Error("Сначала снимите запрет запуска Windows для защищённых файлов.");
  if (action === "setup" || action === "change") {
    if (newPassword.trim().length < 8) throw Error("Введите не менее 8 символов.");
    verifier = await derive(newPassword);
    data.configured = true;
    if (action === "setup") data.enabled = true;
  }
  if (action === "reset") {
    verifier = undefined;
    return {configured:false, enabled:false, apps:[]};
  }
  const item = data.apps.find(p => p.path === path);
  if ((action === "setup" || action === "add") && path) {
    if (item) throw Error("Приложение уже в списке.");
    data.apps.push({path, hidden:0});
  }
  if (action === "remove") data.apps = data.apps.filter(p => p !== item);
  if (action === "restrict") item.launchLocked = true;
  if (action === "release") item.launchLocked = false;
  if (action === "unlock" || action === "launch") {
    item.remaining = minutes * 60;
    item.expiresAt = Date.now() + item.remaining * 1000;
  }
  if (action === "lock" || action === "restrict") item.remaining = item.expiresAt = null;
  if (action === "enable" || action === "disable") {
    data.enabled = action === "enable";
    for (const app of data.apps) app.remaining = app.expiresAt = null;
  }
  return data;
}
