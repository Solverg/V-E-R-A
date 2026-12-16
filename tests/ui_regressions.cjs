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
  await click("▦ Процессы");
  await search("Processes","#search","chrome");
  await click("◉ Network Radar");
  await search("Radar","#search","8.8.8.8");
  await click("⛨ Firewall");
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

  const slow = await page.context().newPage();
  try {
    await slow.route("https://**/*",route=>route.abort());
    await slow.addInitScript(()=>{
      window.isTauri=true;
      window.pending=[];
      window.__TAURI_INTERNALS__={invoke:async (cmd,opts)=>{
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
    const count=()=>slow.evaluate(()=>window.pending.length);
    await click("◉ Network Radar",slow);
    check("first load",await count(),1);
    await click("⊘ Блокировки",slow);
    await slow.evaluate(()=>window.pending[0]("192.0.2.1"));
    await click("◉ Network Radar",slow);
    check("load after leaving",await count(),2);
    await slow.evaluate(()=>window.pending[1]("192.0.2.2"));
    await slow.getByText("192.0.2.2",{exact:true}).waitFor({timeout:4000});
    await click("↻ Обновить",slow);
    check("manual refresh",await count(),3);
    await click("⊘ Блокировки",slow);
    await click("◉ Network Radar",slow);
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
