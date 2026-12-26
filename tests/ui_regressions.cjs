async page => {
  // Use a fresh playwright-cli session on the local Vite preview.
  await page.reload();
  const url = new URL(page.url());
  if (!["127.0.0.1","localhost"].includes(url.hostname)) throw Error("Local preview required");
  await page.getByText("Browser preview", {exact:true}).waitFor({timeout:5000});
  const results = [];
  function check(label, actual, expected) {
    if (actual !== expected) throw Error(label + " expected " + expected + ", got " + actual);
    results.push(label);
  }
  const button = (name,root=page)=>root.getByRole("button",{name,exact:true});
  const click = (name,root)=>button(name,root).click({timeout:5000});
  const view = page.locator("#view"), dialog = page.getByRole("dialog");
  async function search(section, selector, text) {
    const field = page.locator(selector);
    await field.click();
    await page.keyboard.type(text,{delay:45});
    check(section+" input", await field.inputValue(), text);
    check(section+" focus", await field.evaluate(el=>el===document.activeElement), true);
  }
  const menu = await page.locator(".sidebar nav .nav").evaluateAll(buttons => buttons.map(btn => {
    const icon = btn.querySelector(".nav-icon"), label = btn.querySelector(".nav-label");
    const style = getComputedStyle(label);
    return {
      row: btn.offsetHeight, top: btn.offsetTop, icon: icon.offsetLeft, label: label.offsetLeft,
      font: [style.fontFamily, style.fontSize, style.fontWeight, style.lineHeight].join(" "),
      fits: label.scrollWidth <= label.clientWidth && btn.scrollHeight <= btn.clientHeight
    };
  }));
  check("navigation entries", menu.length, 9);
  for (const key of ["row", "icon", "label", "font"]) {
    check("consistent navigation " + key, new Set(menu.map(row => row[key])).size, 1);
  }
  const steps = menu.slice(1).map((row, index) => row.top - menu[index].top);
  check("even navigation spacing", new Set(steps).size, 1);
  check("navigation labels fit", menu.every(row => row.fits), true);
  const sections = page.locator(".sidebar nav .nav, #go-settings");
  for (let index = 0; index < await sections.count(); index++) {
    const section = sections.nth(index);
    const name = await section.getAttribute("data-page") || "settings";
    await section.click();
    const aligned = await view.evaluate(container => {
      const bounds = selector => document.querySelector(selector).getBoundingClientRect();
      const side = bounds(".sidebar"), top = bounds(".topbar");
      const panel = container.querySelector(".workspace-panel").getBoundingClientRect();
      return side.top === top.top && side.bottom === panel.bottom
        && top.left === panel.left && top.right === panel.right
        && bounds(".sidebar-footer").top === bounds(".workspace-panel > footer").top
        && document.documentElement.scrollHeight <= innerHeight;
    });
    check(name + " outer panel alignment", aligned, true);
  }
  await click("Процессы");
  await search("Processes","#search","chrome");
  await click("Network Radar");
  await search("Radar","#search","8.8.8.8");
  await click("Firewall");
  const rows = ()=>page.locator(".firewall-table tbody tr").count();
  const filter = (field,value)=>page.locator('[data-firewall-filter="'+field+'"]').selectOption(value);
  await filter("action","allow");
  check("all + allow",await rows(),1);
  await filter("status","disabled");
  check("disabled + allow",await rows(),1);
  await filter("status","all");
  await filter("action","all");
  await filter("direction","inbound");
  check("all + inbound",await rows(),1);
  await search("Firewall","#firewall-rule-search","Discord");
  await click("⚙");
  const interval=page.locator("[name=scan_interval_sec]");
  const notifications=page.locator("[name=show_notifications]");
  const provider=page.locator("#settings-provider");
  await interval.selectOption("300");
  const initial=await notifications.isChecked();
  await notifications.locator("..").click();
  await provider.selectOption("groq");
  check("draft interval",await interval.inputValue(),"300");
  check("draft notifications",await notifications.isChecked(),!initial);
  await provider.selectOption("gemini");
  check("draft after switching back",await interval.inputValue(),"300");
  const version=await page.locator(".settings-about .about-details span").first().innerText();
  check("version format",/^Версия \d+\.\d+\.\d+$/.test(version),true);
  await page.reload();
  await click("Без пресета");
  await click("Создать пресет");
  const name="Возврат "+Date.now();
  await dialog.getByRole("textbox").fill(name);
  await click("Настроить · Блокировки");
  await click("Очистить список");
  await click("Сохранить пресет");
  await click("Перейти к пресету");
  await click("Переключиться");
  await page.getByRole("textbox",{name:"Поиск"}).fill("discord");
  await click("Kill-on-Launch",view);
  await click(name);
  await click("Без пресета");
  const mode=dialog.getByRole("combobox",{name:"Режим для discord.exe"});
  check("default conflict resolution",await mode.inputValue({timeout:3000}),"kill_on_launch");
  await click("Восстановить");
  check("manual edit retained",await button("Убрать при запуске",view).isVisible(),true);
  await click("Заблокировать",view);
  await click("Без пресета");
  await click(name);
  await click("Переключиться");
  await click("Kill-on-Launch",view);
  await click(name);
  await click("Управление пресетами");
  await click("Удалить "+name);
  await mode.selectOption("permanent");
  check("restore alternative",await mode.inputValue(),"permanent");
  await click("Вернуться и удалить");
  check("permanent rule restored",await button("Разблокировать",view).isVisible(),true);
  await click("Без пресета");
  check("active preset removed",await button(name).count(),0);
  await page.keyboard.press("Escape");

  // All credentials in this preview are throwaway test inputs.
  await page.clock.install();
  await page.reload();
  await click("Защита приложений");
  const appPicker = page.locator("#guard-select");
  const chrome = "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe";
  await appPicker.selectOption(chrome);
  await click("Добавить", view);
  const pass = dialog.locator('[name="password"]');
  const master = "preview-example";
  await dialog.locator('[name="newPassword"]').fill(master);
  await dialog.locator('[name="repeat"]').fill("not-matching");
  await click("Включить защиту",dialog);
  check("new password confirmation", await dialog.getByRole("alert").innerText(), "Пароли не совпадают.");
  await dialog.locator('[name="repeat"]').fill(master);
  await click("Включить защиту",dialog);
  await view.getByText("Под паролем",{exact:true}).waitFor({timeout:5000});
  await click("Разблокировать",view);
  await pass.fill("wrong");
  await click("Разблокировать",dialog);
  await dialog.getByText("Неверный пароль.",{exact:true}).waitFor({timeout:5000});
  check("wrong password cleared", await pass.inputValue(), "");
  await pass.fill(master);
  await dialog.getByRole("combobox").selectOption("15");
  await click("Разблокировать",dialog);
  await view.getByText("Доступ ещё 15 мин.",{exact:true}).waitFor({timeout:5000});
  await page.clock.fastForward(61000);
  check("preview timer counts down",await view.getByText("Доступ ещё 14 мин.",{exact:true}).isVisible(),true);
  await click("Закрыть доступ",view);
  await click("Запретить запуск",view);
  await pass.fill(master);
  await click("Запретить запуск",dialog);
  await button("Запустить один раз",view).waitFor({timeout:5000});
  check("restricted row cannot be removed",await button("Убрать",view).count(),0);
  await click("Запустить один раз",view);
  await pass.fill(master);
  await click("Запустить",dialog);
  await view.getByText("Доступ ещё 5 мин.",{exact:true}).waitFor({timeout:5000});
  check("launch preserves Windows restriction",await button("Снять запрет",view).isVisible(),true);
  await click("Отключить защиту",view);
  await pass.fill(master);
  await click("Отключить",dialog);
  await dialog.getByText(/Сначала снимите запрет запуска/).waitFor({timeout:5000});
  await click("Отмена",dialog);
  await click("Снять запрет",view);
  await pass.fill("wrong");
  await click("Снять запрет",dialog);
  await dialog.getByText("Неверный пароль.",{exact:true}).waitFor({timeout:5000});
  await pass.fill(master);
  await click("Снять запрет",dialog);
  await button("Запретить запуск",view).waitFor({timeout:5000});
  check("release preserves window rule",await view.locator(".guard-row").count(),1);
  await page.clock.fastForward(301000);
  check("preview timer expires",await button("Разблокировать",view).isVisible(),true);
  await click("Отключить защиту",view);
  await pass.fill("wrong");
  await click("Отключить",dialog);
  await dialog.getByText("Неверный пароль.",{exact:true}).waitFor({timeout:5000});
  await page.keyboard.press("Escape");
  check("cancel keeps protection",await button("Отключить защиту",view).isVisible(),true);
  await click("Отключить защиту",view);
  await pass.fill(master);
  await click("Отключить",dialog);
  await button("Удалить пароль",view).waitFor({timeout:5000});
  check("disable keeps password",await button("Сменить пароль",view).isVisible(),true);
  await click("Удалить пароль",view);
  await pass.fill(master);
  await click("Удалить пароль",dialog);
  await button("Задать пароль",view).waitFor({timeout:5000});
  check("password reset clears rules",await view.locator(".guard-row").count(),0);

  const slow = await page.context().newPage();
  try {
    await slow.route("https://**/*",route=>route.abort());
    await slow.addInitScript(()=>{
      window.isTauri=true;
      window.pending=[];
      window.handlers={};
      const rule={path:"C:\\Apps\\Sample.exe",hidden:0};
      const status={configured:true,enabled:true,apps:[rule]};
      window.__TAURI_INTERNALS__={metadata:{currentWindow:{label:"main"}},transformCallback:fn=>fn,invoke:async (cmd,opts)=>{
        if(cmd==="plugin:event|listen"){window.handlers[opts.event]=opts.handler;return 1}
        if(cmd==="protection_status")return status;
        if(cmd==="protection_action"){
          if (opts.action==="quit" && opts.password!=="preview-example") throw "Неверный пароль.";
          if (opts.action==="quit") window.didQuit=true;
          return status;
        }
        if(cmd!=="backend_request") return null;
        const {action}=JSON.parse(opts.request);
        let data=({"presets.list":{presets:[],active_id:null},"settings.get":{auto_download_updates:false},
          "processes.snapshot":{processes:[],statistics:{}},"rules.list":[]})[action];
        if(action==="network.snapshot"){
          const ip=await new Promise(resolve=>window.pending.push(resolve));
          data={connections:[],public_ip:{ip}};
        }
        return JSON.stringify({ok:true,data});
      }};
    });
    await slow.goto(url.href);
    await slow.waitForFunction(()=>window.handlers["protection-prompt"]);
    check("desktop controls", await slow.locator(".window-controls button").count(), 3);
    check("header drag region", await slow.locator(".topbar").getAttribute("data-tauri-drag-region"), "deep");
    check("header actions stay clickable", await slow.locator(".topbar-actions").getAttribute("data-tauri-drag-region"), "false");
    const show=()=>slow.evaluate(()=>window.handlers["protection-prompt"]({payload:"C:\\Apps\\Sample.exe"}));
    await show();
    await show();
    const exit = slow.getByRole("dialog");
    check("window event asks for password",await exit.getByRole("heading").innerText(),"Открыть приложение");
    await click("Отмена",exit);
    check("duplicate window events coalesced",await exit.count(),0);
    await show();
    await slow.evaluate(()=>window.handlers["protection-exit"]({}));
    check("quit takes priority",await exit.getByRole("heading").innerText(),"Выйти из V.E.R.A.?");
    await exit.locator("input").fill("wrong");
    await click("Выйти",exit);
    await exit.getByText("Неверный пароль.",{exact:true}).waitFor({timeout:5000});
    await click("Отмена",exit);
    check("cancel exit after wrong password",await slow.evaluate(()=>!!window.didQuit),false);
    await slow.evaluate(()=>window.handlers["protection-exit"]({}));
    await exit.locator("input").fill(master);
    await click("Выйти",exit);
    check("exit submits password",await slow.evaluate(()=>!!window.didQuit),true);
    const count=()=>slow.evaluate(()=>window.pending.length);
    await click("Network Radar",slow);
    check("first load",await count(),1);
    await click("Блокировки",slow);
    await slow.evaluate(()=>window.pending[0]("192.0.2.1"));
    await click("Network Radar",slow);
    check("load after leaving",await count(),2);
    await slow.evaluate(()=>window.pending[1]("192.0.2.2"));
    await slow.getByText("192.0.2.2",{exact:true}).waitFor({timeout:4000});
    await click("↻ Обновить",slow);
    check("manual refresh",await count(),3);
    await click("Блокировки",slow);
    await click("Network Radar",slow);
    check("reopen with old request still pending",await count(),4);
    await slow.evaluate(()=>window.pending[2]("192.0.2.3"));
    await click("↻ Обновить",slow);
    check("stale response cannot release the new request",await count(),4);
    await slow.evaluate(()=>window.pending[3]("192.0.2.4"));
    await slow.getByText("192.0.2.4",{exact:true}).waitFor({timeout:4000});
  } finally {
    await slow.close();
  }
  return {passed:results.length, results, version};
}
