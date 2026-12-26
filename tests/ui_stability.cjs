async page => {
  // Run on the Vite preview. Every IPC reply is local to this test page.
  const url = new URL(page.url());
  if (!["127.0.0.1","localhost"].includes(url.hostname)) throw Error("Local preview required");
  const ui = await page.context().newPage();
  const failures = [], errors = [];
  let checks = 0;
  function check(label, actual, expected) {
    checks++;
    if (actual !== expected) failures.push({label,actual,expected});
  }
  const click = name => ui.getByRole("button",{name,exact:true}).click({timeout:4000});
  const fire = (name, payload) => ui.evaluate(([event,payload]) => window.events[event]({payload}),[name,payload]);
  const idle = () => ui.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(() => done(true)))));
  const pause = kind => ui.evaluate(kind => {window.waiting[kind]=[];window.hold[kind]=true},kind);
  const resume = (kind,index=0) => ui.evaluate(([k,i])=>{
    window.hold[k]=false;
    window.waiting[k][i]();
  },[kind,index]);
  const waitForRequest = (kind,n=1) => ui.waitForFunction(([kind,n])=>window.waiting[kind]?.length>=n,[kind,n],{timeout:4000});
  const list = ui.locator("#guard-select");
  const pane = ui.locator(".guard-page");
  const dialog = ui.locator(".guard-dialog[open]");
  ui.on("pageerror", err => errors.push(err.message));
  try {
    await ui.setViewportSize({width:1024,height:700});
    await ui.route("https://**/*",route=>route.abort());
    await ui.addInitScript(()=>{
      window.isTauri=true;
      window.hold={};
      window.waiting={};
      window.events={};
      window.saves=0;
      window.statusData={configured:true,enabled:true,
        apps:Array.from({length:15},(_,i)=>({path:"C:\\Apps\\Window-"+i+".exe",hidden:0}))};
      window.currentApp="Old";
      const settings={autostart:false,monitoring_enabled:false,scan_interval_sec:30,show_notifications:true,auto_download_updates:false};
      const delay=async kind=>{
        if (window.hold[kind]) await new Promise(resolve=>(window.waiting[kind]??=[]).push(resolve));
      };
      window.__TAURI_INTERNALS__={metadata:{currentWindow:{label:"main"}},transformCallback:fn=>fn,invoke:async(cmd,opts)=>{
        if(cmd==="plugin:event|listen"){window.events[opts.event]=opts.handler;return 1}
        if(cmd==="protection_status"){const copy=structuredClone(window.statusData);await delay(cmd);return copy}
        if(cmd==="protection_action")return structuredClone(window.statusData);
        if(cmd!=="backend_request")return null;
        const {action,values}=JSON.parse(opts.request);
        const exe=window.currentApp+".exe";
        let data=({
          "presets.list":{presets:[],active_id:null},
          "processes.snapshot":{processes:[],statistics:{}},
          "processes.list":[{name:exe,exe:"C:\\Apps\\"+exe}],
          "settings.get":{...settings},
          "rules.list":[]
        })[action];
        if(action==="settings.set")window.saves++;
        await delay(action);
        if(action==="settings.set" && window.failWrite) return JSON.stringify({ok:false,error:"Тестовая ошибка записи"});
        if(action==="settings.set")data=Object.assign(settings,values);
        return JSON.stringify({ok:true,data});
      }};
    });
    await ui.goto(url.href);
    await ui.getByText("Backend подключён",{exact:true}).waitFor({timeout:5000});
    await pause("processes.list");
    await click("Защита приложений");
    await waitForRequest("processes.list");
    await click("Блокировки");
    await ui.evaluate(()=>{window.currentApp="New"});
    await click("Защита приложений");
    await waitForRequest("processes.list",2);
    await resume("processes.list",1);
    await list.selectOption("C:\\Apps\\New.exe",{timeout:3000});
    await resume("processes.list",0);
    await idle();
    await ui.evaluate(()=>window.statusData.apps[0].hidden=1);
    await fire("protection-changed");
    await ui.getByText("Скрыто окон · 1",{exact:true}).waitFor({timeout:3000});
    check("late list cannot replace newer choices",await list.locator("option").last().textContent(),"New.exe · C:\\Apps\\New.exe");
    check("selection survives late response",await list.inputValue(),"C:\\Apps\\New.exe");

    await list.focus();
    await list.evaluate(el=>window.picker=el);
    await fire("protection-changed");
    check("refresh keeps control focus",await list.evaluate(el=>document.activeElement===el),true);
    check("unchanged status keeps picker open",await list.evaluate(el=>window.picker===el),true);
    const scroll = await pane.evaluate(el=>el.scrollTop=350);
    await ui.evaluate(()=>window.statusData.apps[1].remaining=300);
    await fire("protection-changed");
    await ui.getByText("Доступ ещё 5 мин.",{exact:true}).waitFor({timeout:3000});
    check("changed row keeps scroll position",await pane.evaluate(el=>el.scrollTop),scroll);
    check("changed row keeps picker focus",await list.evaluate(el=>document.activeElement===el),true);

    await pause("protection_status");
    await ui.evaluate(()=>{
      window.pendingPrompt=window.events["protection-prompt"]({payload:window.statusData.apps[0].path});
    });
    await waitForRequest("protection_status");
    await fire("protection-dismiss");
    await resume("protection_status");
    await ui.evaluate(()=>window.pendingPrompt);
    check("late window event stays dismissed",await dialog.count(),0);
    if(await dialog.count())await click("Отмена");

    await fire("protection-prompt","C:\\Apps\\Window-0.exe");
    await fire("protection-prompt","c:\\apps\\window-0.exe");
    await click("Отмена");
    await idle();
    check("one dialog per application",await dialog.count(),0);
    if(await dialog.count())await click("Отмена");

    await pause("protection_status");
    await ui.evaluate(()=>{
      window.prompts=[2,3].map(i=>window.events["protection-prompt"]({payload:window.statusData.apps[i].path}));
    });
    await waitForRequest("protection_status",2);
    await resume("protection_status",1);
    await ui.evaluate(()=>window.prompts[1]);
    check("later prompt waits for earlier event",await dialog.count(),0);
    await resume("protection_status",0);
    await ui.evaluate(()=>window.prompts[0]);
    check("first pending dialog",await dialog.locator("strong").innerText({timeout:3000}),"Window-2.exe");
    await click("Отмена");
    check("next pending dialog",await dialog.locator("strong").innerText({timeout:3000}),"Window-3.exe");
    await click("Отмена");

    await pause("settings.get");
    await click("⚙");
    await waitForRequest("settings.get");
    const save=ui.locator('#settings-form button[type="submit"]:visible');
    check("disabled while loading",await save.isDisabled(),true);
    await resume("settings.get");
    await idle();
    const interval=ui.locator('[name="scan_interval_sec"]');
    await interval.selectOption("180");
    await pause("settings.set");
    await save.click();
    await waitForRequest("settings.set");
    check("disabled while saving",await save.isDisabled(),true);
    await ui.locator("#settings-form").evaluate(form=>form.requestSubmit());
    await interval.selectOption("600");
    await resume("settings.set");
    await idle();
    check("edits made during save survive",await interval.inputValue(),"600");
    check("only one request",await ui.evaluate(()=>window.saves),1);
    await save.click();
    await idle();
    await click("Блокировки");
    await click("⚙");
    await idle();
    check("next save persists the latest draft",await interval.inputValue(),"600");
    check("save becomes available again",await ui.evaluate(()=>window.saves),2);
    await interval.selectOption("60");
    await ui.evaluate(()=>window.failWrite=true);
    await save.click();
    await ui.getByText("Тестовая ошибка записи",{exact:true}).waitFor({timeout:3000});
    check("failed save keeps draft",await interval.inputValue(),"60");
    check("failed save allows retry",await save.isEnabled(),true);
    await ui.evaluate(()=>window.failWrite=false);
    await pause("settings.set");
    await save.click();
    await waitForRequest("settings.set");
    await pause("settings.get");
    await click("↻ Обновить");
    await waitForRequest("settings.get");
    await resume("settings.set");
    await idle();
    await resume("settings.get");
    await idle();
    check("late refresh cannot roll back a successful retry",await interval.inputValue(),"60");
    check("ready after overlapping requests",await save.isEnabled(),true);
    check("no frontend exceptions",errors.join(", "),"");
    if(failures.length)throw Error(JSON.stringify({checks,failures}));
    return {passed:checks};
  } finally {
    await ui.close();
  }
}
