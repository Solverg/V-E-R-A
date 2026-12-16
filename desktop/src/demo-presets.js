// Browser preview only. Its state is separate from the Python sidecar and Windows.
const storageKey = "vera.preview.presets.v1";
const fields = ["monitoring_enabled", "scan_interval_sec", "show_notifications"];
const modes = ["permanent","kill_on_launch"];
const monitor = values => Object.fromEntries(fields.map(k=>[k,values[k]]));
const merge = (rows, saved) => rows.map(r=>saved.find(s=>s.id===r.id)||r);
const project = (rows,mode) => rows.filter(r=>r.mode===mode).map(({name,exe_path,enabled})=>({name,exe_path,enabled}));

function resolveModes(before, after, payload) {
  const conflicts = new Map();
  const overlapping = new Set();
  for (const mode of modes) {
    const other = mode === "permanent" ? "kill_on_launch" : "permanent";
    for (const rule of after[mode]) {
      const id = rule.name.toLowerCase();
      if (!after[other].some(r=>r.name.toLowerCase()===id &&
          (!r.exe_path || !rule.exe_path || r.exe_path.toLowerCase()===rule.exe_path.toLowerCase()))) continue;
      if (payload.id) throw new Error("Один процесс выбран в двух режимах.");
      overlapping.add(rule);
      if (!conflicts.has(id) || before[mode].some(r=>r.name===rule.name && r.exe_path===rule.exe_path)) {
        conflicts.set(id, {id, name:rule.name, mode:payload.return_modes?.[id] || mode});
      }
    }
  }
  for (const mode of modes) {
    after[mode] = after[mode].filter(r=>!overlapping.has(r) || conflicts.get(r.name.toLowerCase()).mode===mode);
  }
  return [...conflicts.values()];
}

export function previewBackend(initial, update) {
  let data = {presets:[], active_id:null, baseline:null, revision:0, current:initial};
  try { data = JSON.parse(localStorage.getItem(storageKey)) || data; } catch {}
  update(data.current);
  const pub = () => structuredClone({presets:data.presets,active_id:data.active_id,revision:data.revision,monitoring:data.current.monitoring});
  function persist() {
    data.revision++;
    localStorage.setItem(storageKey,JSON.stringify(data));
    update(data.current);
  }
  function profile(id) {return data.presets.find(p=>p.id===id)}
  function store(draft) {
    const p={...draft,id:draft.id||crypto.randomUUID()};
    data.presets=[...data.presets.filter(item=>item.id!==p.id),p];
    return p.id;
  }
  function presets(action, payload) {
    if(action==="presets.list")return pub();
    if(action==="presets.capture")return structuredClone(Object.fromEntries(payload.keys.map(k=>[k,data.current[k]])));
    if(payload.revision!==data.revision)throw new Error("Откройте меню заново.");
    if(action==="presets.save"){
      const id=store(payload.draft); persist();
      return {...pub(),saved_id:id};
    }
    if(action==="presets.delete"){
      data.presets=data.presets.filter(p=>p.id!==payload.id);persist();return pub();
    }
    const target=payload.id?(payload.draft||profile(payload.id)).categories:data.baseline;
    const before=structuredClone(data.current),after={...before,...target};
    for (const k of ["startup","firewall"]) {
      if(target[k]) after[k]=merge(before[k],target[k].filter(r=>!payload.skip?.includes(r.id)));
    }
    const conflicts=resolveModes(before, after, payload);
    if(action==="presets.preview")return {before,after,conflicts,keys:Object.keys(target),issues:[],token:data.revision};
    if(action!=="presets.apply"||payload.token!==data.revision)throw new Error("Повторите предпросмотр.");
    if(payload.draft)store(payload.draft);
    if(payload.remove_active)data.presets=data.presets.filter(p=>p.id!==data.active_id);
    data.baseline=payload.id?(data.baseline||before):null;
    data.current=structuredClone(after);data.active_id=payload.id;persist();
    return pub();
  }
  return {
    presets,
    record(action, result, rules, firewall, payload) {
      const current=data.current, changed=[];
      if(action.startsWith("rules.")){
        for(const k of modes) {
          const next=project(rules,k);
          if(JSON.stringify(current[k])!==JSON.stringify(next)){current[k]=next;changed.push(k)}
        }
      }else if(action==="settings.set"){
        current.monitoring={...current.monitoring,...monitor(result)};changed.push("monitoring");
      }else if(action.startsWith("firewall.")){
        current.firewall=structuredClone(firewall);changed.push("firewall");
      }else if(action==="startup.toggle"){
        const row=current.startup.find(r=>r.id===payload.item.raw_key);
        row.enabled=!row.enabled;changed.push("startup");
      }
      for(const k of changed){
        const p=profile(data.active_id);
        if(p?.categories[k])p.categories[k]=structuredClone(current[k]);
        else if(data.baseline)data.baseline[k]=structuredClone(current[k]);
      }
      if(changed.length)persist();
    }
  };
}
