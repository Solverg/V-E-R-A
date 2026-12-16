"""Personal presets. The desktop gate serializes these short-lived sidecar calls."""
from __future__ import annotations

import hashlib
import json
import uuid
from collections import Counter
from copy import deepcopy
from pathlib import Path

from backend.settings_store import SCAN_INTERVALS
from backend.startup import StartupManager
from backend.storage import write_json

MODES = ("permanent", "kill_on_launch")
SYSTEM = ("firewall", "startup")
KEYS = (*MODES, *SYSTEM, "monitoring")
MONITOR = ("monitoring_enabled", "scan_interval_sec", "show_notifications")
FW_FIELDS = ("id", "label", "program", "action", "direction", "profile", "protocol",
             "local_port", "remote_port", "remote_ip", "enabled")
STARTUP_FIELDS = ("id", "name", "source", "enabled")
MUTATIONS = {
    "settings.set", "rules.upsert", "rules.toggle", "rules.delete", "processes.enforce",
    "firewall.create", "firewall.update", "firewall.toggle", "firewall.delete", "startup.toggle",
}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def by_id(items):
    result = {item["id"]: item for item in items}
    if len(result) != len(items):
        raise ValueError("Обнаружены повторяющиеся записи. Проверьте список.")
    return result


def startup_entry(item):
    # Never persist a registry command line or accept a raw toggle target from a profile.
    source, raw = item["source"], item["raw_key"].casefold()
    target = item["target_path"]
    if source.startswith("FOLDER"):
        raw, target = raw.removesuffix(".disabled"), ""
    return {"id": digest([source, raw, target]), "name": item["name"],
            "source": source, "enabled": item["status"] == "active"}


def startup_rows():
    # A duplicate Run value in the legacy backup and the current backup has
    # no unambiguous restore destination. Leave both copies untouched.
    rows = StartupManager.list(resolve_shortcuts=False)

    def slot(row):
        key = row["raw_key"].casefold()
        if row["source"].startswith("FOLDER"):
            key = key.removesuffix(".disabled")
        return row["source"], key

    counts = Counter(map(slot, rows))
    return [row for row in rows if counts[slot(row)] == 1
            and row["raw_key"] and row["name"].strip() and row["name"] not in StartupManager.SELF]


def safe_record(row, fields):
    if not isinstance(row, dict) or type(row.get("enabled")) is not bool:
        raise ValueError("Проверьте состояние правила.")
    if any(not isinstance(row.get(k), str) or not row[k].strip() for k in fields if k != "enabled"):
        raise ValueError("Не хватает параметров правила.")
    return {k: row[k] for k in fields}


def read_state(path):
    if not path.exists():
        return {"version": 1, "presets": [], "active_id": None, "baseline": {}, "counts": {}}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        if (state["version"] != 1 or not isinstance(state["presets"], list)
                or not isinstance(state["baseline"], dict) or not isinstance(state["counts"], dict)
                or state["active_id"] is not None and state["active_id"] not in by_id(state["presets"])):
            raise ValueError()
        return state
    except (ValueError, TypeError, KeyError) as exc:
        raise ValueError("Файл presets.json повреждён. Данные не перезаписаны.") from exc


class Presets:
    def __init__(self, service):
        self.s = service
        self.path = service.data_dir / "presets.json"
        self.state = read_state(self.path)
        self.profiles = by_id(self.state["presets"])

    def commit(self, state):
        write_json(self.path, state)
        self.state = state
        self.profiles = by_id(state["presets"])

    def public(self):
        return {"presets": self.state["presets"], "active_id": self.state["active_id"],
                "revision": digest(self.state), "pending": bool(self.state.get("pending")),
                "monitoring": self.monitor()}

    def monitor(self):
        return {k: self.s.settings.data[k] for k in MONITOR}

    def rules(self):
        result = {mode: [] for mode in MODES}
        for rule in self.s._load_rules(strict=True).values():
            result[rule.mode].append({"name": rule.name, "exe_path": rule.exe_path, "enabled": rule.enabled})
        return result

    def capture(self, keys):
        result = {}
        if not isinstance(keys, (list, tuple, dict)) or any(k not in KEYS for k in keys):
            raise ValueError("Неизвестная категория пресета.")
        if any(k in keys for k in MODES):
            result.update({k: v for k, v in self.rules().items() if k in keys})
        if "monitoring" in keys:
            if self.s.settings.read_error:
                raise ValueError("Не удалось прочитать settings.json. Проверьте файл перед переключением.")
            result["monitoring"] = self.monitor()
        if "firewall" in keys:
            items = [safe_record(r, FW_FIELDS) for r in self.s.firewall.observed()]
            result["firewall"] = sorted(items, key=lambda r: r["id"])
        if "startup" in keys:
            items = [startup_entry(row) for row in startup_rows()]
            result["startup"] = sorted(items, key=lambda r: r["id"])
        return result

    def clean(self, data):
        if not isinstance(data, dict) or not data or any(k not in KEYS for k in data):
            raise ValueError("Выберите хотя бы одну доступную категорию.")
        cleaned = {}
        for k, value in data.items():
            if k == "monitoring":
                if (not isinstance(value, dict) or type(value.get("monitoring_enabled")) is not bool
                        or type(value.get("show_notifications")) is not bool
                        or value.get("scan_interval_sec") not in SCAN_INTERVALS):
                    raise ValueError("Проверьте настройки мониторинга.")
                cleaned[k] = {key: value[key] for key in MONITOR}
                continue
            if not isinstance(value, list):
                raise ValueError("Ожидается список правил.")
            if k in MODES:
                items = []
                for row in value:
                    item = safe_record(row, ("name", "enabled"))
                    path = row.get("exe_path", "")
                    if not isinstance(path, str) or "\x00" in path:
                        raise ValueError("Проверьте путь к программе.")
                    item.update(name=item["name"].strip(), exe_path=path.strip())
                    self.s._ensure_not_vera_process(item["name"], item["exe_path"])
                    items.append(item)
                cleaned[k] = items
            else:
                fields = FW_FIELDS if k == "firewall" else STARTUP_FIELDS
                items = [safe_record(row, fields) for row in value]
                by_id(items)
                if k == "firewall":
                    for item in items:
                        self.s._ensure_not_vera_firewall_target(item)
                cleaned[k] = items
        self.check_modes(cleaned)
        return cleaned

    def check_modes(self, data):
        seen = {}
        for mode in MODES:
            for item in data.get(mode, []):
                name, path = item["name"], item["exe_path"].lower()
                previous = seen.setdefault(name.lower(), {})
                if path in previous or any(other != mode and (not path or not p) for p, other in previous.items()):
                    raise ValueError(f"Конфликт правил для {name}. Проверьте оба режима и правила без пути.")
                previous[path] = mode

    @staticmethod
    def resolve_return(before, after, choices):
        """A manual edit outside a preset can overlap a rule hidden in its baseline."""
        if not isinstance(choices, dict):
            raise ValueError("Проверьте выбранные режимы.")
        def key(row):
            return row["name"].lower(), row["exe_path"].lower()

        live = {mode: {key(r) for r in before[mode]} for mode in MODES}
        paths = {}
        for mode in MODES:
            for item in after[mode]:
                name, path = key(item)
                paths.setdefault((mode, name), set()).add(path)
        conflicts = {}
        overlapping = {mode: set() for mode in MODES}
        for mode, other in (MODES, MODES[::-1]):
            for item in after[mode]:
                name, path = key(item)
                opposite = paths.get((other, name))
                if not opposite or (path and "" not in opposite and path not in opposite):
                    continue
                overlapping[mode].add((name, path))
                conflict = conflicts.setdefault(name, {"id": name, "name": item["name"], "mode": mode})
                if (name, path) in live[mode]:
                    conflict["mode"] = mode
        for name, conflict in conflicts.items():
            mode = choices.get(name, conflict["mode"])
            if mode not in MODES:
                raise ValueError("Выберите один режим для " + conflict["name"])
            conflict["mode"] = mode
        for mode in MODES:
            after[mode] = [r for r in after[mode] if key(r) not in overlapping[mode]
                           or conflicts[r["name"].lower()]["mode"] == mode]
        return list(conflicts.values())

    def draft(self, raw):
        name = str(raw.get("name") or "").strip()
        ident = raw.get("id")
        if ident is not None and ident not in self.profiles:
            raise ValueError("Пресет больше не существует.")
        if not name or len(name) > 80:
            raise ValueError("Введите название пресета до 80 символов.")
        if any(p["name"].casefold() == name.casefold() and p["id"] != ident for p in self.profiles.values()):
            raise ValueError("Пресет с таким именем уже существует.")
        return {"name": name, "id": ident or uuid.uuid4().hex, "categories": self.clean(raw.get("categories"))}

    def plan(self, request):
        ident = request["id"]
        profile = self.profiles.get(ident)
        if ident is not None and not profile:
            raise ValueError("Пресет больше не существует.")
        if "draft" in request:
            profile = self.draft(request["draft"])
            if profile["id"] != ident or ident != self.state["active_id"]:
                raise ValueError("Изменился активный пресет.")
        target = self.clean(profile["categories"]) if profile else deepcopy(self.state["baseline"])
        keys = [*MODES, "monitoring", *(k for k in SYSTEM if k in target)]
        before = self.capture(keys)
        after = {**before, **target}
        conflicts = [] if profile else self.resolve_return(before, after, request.get("return_modes", {}))
        self.check_modes(after)
        issues = []
        admin_required = []
        skip = set(request.get("skip", []))
        for k in MODES:
            if k not in target:
                continue
            for item in target[k]:
                path = item["exe_path"]
                if path and not Path(path).is_file() and item["enabled"] and item not in before[k]:
                    issues.append(f"Файл не найден: {path}. Сохранится правило с точным путём.")
        for k in SYSTEM:
            if k not in target:
                continue
            available = by_id(before[k])
            keep = []
            for item in target[k]:
                if item["id"] in skip:
                    continue
                old = available.get(item["id"])
                if not old:
                    issues.append(f"Запись недоступна и будет пропущена: {item.get('label') or item['name']}.")
                    continue
                if k == "firewall" and item != old:
                    self.s._ensure_not_vera_firewall_target(old)
                    if not Path(old["program"]).is_file() or not Path(item["program"]).is_file():
                        issues.append(f"Нет файла для «{item['label']}». Правило Firewall будет пропущено.")
                        continue
                if k == "startup":
                    item = dict(old, enabled=item["enabled"])
                    if (item["enabled"] != old["enabled"] and old["source"] in {
                            "HKLM", "FOLDER_SYSTEM", "TASK_SCHEDULER"} and not StartupManager.is_admin()):
                        admin_required.append(item["id"])
                        issues.append(f"Для «{old['name']}» запустите V.E.R.A. от имени администратора или выберите «Оставить как есть».")
                keep.append(item)
            # Scope the preview and rollback to explicitly referenced system objects.
            after[k] = keep
            before[k] = [available[r["id"]] for r in keep]
        plan = {"before": before, "after": after, "issues": issues, "keys": list(target),
                "conflicts": conflicts,
                "admin_required": admin_required}
        plan["token"] = digest([self.state, profile, plan, bool(request.get("remove_active"))])
        return profile, plan

    def set_system(self, key, target, expected=None):
        if key == "startup":
            matches = [row for row in startup_rows() if startup_entry(row)["id"] == target["id"]]
            if len(matches) != 1:
                raise ValueError(f"Запись «{target['name']}» изменилась или удалена.")
            row = matches[0]
            if startup_entry(row)["enabled"] != target["enabled"]:
                StartupManager.toggle(row)
        else:
            live = by_id(self.s.firewall.observed()).get(target["id"])
            if live is None:
                raise ValueError(f"Правило «{target['label']}» больше не существует.")
            current = safe_record(live, FW_FIELDS)
            if current != target:
                if expected is not None and current != expected:
                    raise ValueError("Правило Firewall изменилось после предпросмотра.")
                self.s._ensure_not_vera_firewall_target(target)
                self.s._ensure_not_vera_firewall_target(live)
                self.s.firewall.set_snapshot(target, live)
        actual = by_id(self.capture([key])[key]).get(target["id"])
        if actual != target:
            raise RuntimeError(f"Windows не подтвердила изменение «{target.get('label') or target.get('name')}».")

    def write_rules(self, data, counts):
        rules = self.s._load_rules(strict=True)
        counts.update({k: rule.kill_count for k, rule in rules.items() if rule.kill_count})
        replacement = {k: r for k, r in rules.items() if r.mode not in data}
        for mode in MODES:
            for row in data.get(mode, []):
                key = self.s.rule_key(row["name"], row["exe_path"])
                if key in replacement:
                    raise ValueError("Конфликт режимов для " + row["name"])
                replacement[key] = self.s.make_rule(mode=mode, kill_count=counts.pop(key, 0), **row)
        for key in replacement:
            counts.pop(key, None)
        self.s._save_rules(replacement)

    def recover(self):
        pending = self.state.get("pending")
        if not pending:
            return self.public()
        restored = deepcopy(self.state)
        failures = []
        for key, old in reversed(pending["steps"]):
            try:
                if key in SYSTEM:
                    self.set_system(key, old)
                elif key == "rules":
                    current = self.rules()
                    if any(current[k] != v for k, v in old.items()):
                        self.write_rules(old, dict(pending["counts"]))
                elif key == "monitoring":
                    if self.monitor() != old:
                        self.s.settings.set(dict(old))
                elif key == "membership":
                    selected = by_id(restored["presets"])[restored["active_id"]]["categories"]
                    owned = self.s.firewall._load()
                    if old["action"] == "firewall.create":
                        added = owned.keys() - set(old["ids"])
                        if len(added) > 1:
                            raise ValueError("Список правил Firewall изменился во время восстановления.")
                        for ident in added:
                            self.record_edit(old, {"data": owned[ident]}, selected, restored["baseline"], None)
                    elif old["id"] not in owned:
                        self.record_edit(old, {}, selected, restored["baseline"], None)
                else:
                    raise ValueError("Неизвестный шаг восстановления.")
            except Exception as exc:
                failures.append(f"{key}: {exc}")
        if failures:
            raise RuntimeError("Не удалось полностью восстановить настройки. " + " ".join(failures))
        del restored["pending"]
        self.commit(restored)
        return self.public()

    def apply(self, request):
        profile, plan = self.plan(request)
        if plan["token"] != request.get("token"):
            raise ValueError("Данные изменились. Повторите предпросмотр.")
        if plan["admin_required"]:
            raise PermissionError("Для системных записей нужны права администратора. Можно оставить их как есть.")
        state = deepcopy(self.state)
        saved = by_id(state["presets"])
        if profile:
            saved[profile["id"]] = profile
        if request.get("remove_active") and profile is None:
            saved.pop(state["active_id"], None)
        state["presets"] = list(saved.values())
        state["active_id"] = profile["id"] if profile else None
        before, after = plan["before"], plan["after"]
        base = state["baseline"]
        steps = []
        for k in plan["keys"]:
            if k in SYSTEM:
                original = by_id(base.get(k, []))
                for old, new in zip(before[k], after[k]):
                    if old != new:
                        original.setdefault(old["id"], old)
                        steps.append((k, old, new))
                base[k] = list(original.values())
            else:
                base.setdefault(k, before[k])
        if not profile:
            state["baseline"] = {}
        changed = [k for k in MODES if before[k] != after[k]]
        if changed:
            steps.append(("rules", {k: before[k] for k in changed}, {k: after[k] for k in changed}))
        if before["monitoring"] != after["monitoring"]:
            steps.append(("monitoring", before["monitoring"], after["monitoring"]))
        pending = {"counts": dict(self.state["counts"]), "steps": []}
        try:
            for key, old, new in steps:
                if key == "rules":
                    pending["counts"].update({i: r.kill_count for i, r in self.s._load_rules().items()})
                pending["steps"].append([key, old])
                self.commit({**self.state, "pending": pending})
                if key in SYSTEM:
                    self.set_system(key, new, old)
                elif key == "rules":
                    self.write_rules(new, state["counts"])
                else:
                    self.s.settings.set(dict(new))
            self.commit(state)
        except Exception as exc:
            try:
                self.recover()
            except Exception as recovery:
                raise RuntimeError(f"{exc}. {recovery}") from exc
            raise RuntimeError(f"Переключение отменено. {exc}") from exc
        return self.public()

    def track(self, request, dispatch):
        """Route ordinary application edits to the active profile or to the baseline."""
        self.ensure_ready()
        active = self.profiles.get(self.state["active_id"])
        action = request["action"]
        if not active or action == "processes.enforce":
            return dispatch(request)
        if request.get("active_id", active["id"]) != active["id"]:
            raise ValueError("Активный пресет изменился. Обновите экран.")
        group = action.split(".")[0]
        # Keep the undo journal independent of the working copy. If writing
        # the journal fails, no live edit has taken place yet.
        state = deepcopy(self.state)
        selected = by_id(state["presets"])[active["id"]]["categories"]
        base = state["baseline"]
        pending = {"steps": [], "counts": {}}
        original = None
        if group == "rules":
            original = self.rules()
            pending["counts"] = {k: r.kill_count for k, r in self.s._load_rules().items()}
            pending["steps"].append(["rules", original])
        elif group == "settings":
            if not any(k in request.get("values", {}) for k in MONITOR):
                return dispatch(request)
            if "monitoring" not in selected and "monitoring" not in base:
                return dispatch(request)
            original = self.capture(["monitoring"])["monitoring"]
            pending["steps"].append(["monitoring", original])
        elif group in SYSTEM:
            item_id = startup_entry(request["item"])["id"] if group == "startup" else request.get("id")
            tracked = any(item_id in by_id(c.get(group, [])) for c in (selected, base))
            if not tracked and not (action == "firewall.create" and group in selected):
                return dispatch(request)
            if action == "startup.toggle":
                original = by_id(self.capture(["startup"])["startup"]).get(item_id)
                if not original or original != startup_entry(request["item"]):
                    raise ValueError("Запись автозапуска изменилась. Обновите список.")
            elif action in {"firewall.toggle", "firewall.update"}:
                original = by_id(self.capture(["firewall"])["firewall"]).get(request["id"])
                if not original:
                    raise ValueError("Правило Firewall больше не существует.")
            if original:
                pending["steps"].append([group, original])
            else:
                # A created or deleted Windows rule cannot be toggled back.
                # Reconcile membership from the owned index after a restart.
                pending["steps"].append(["membership", {
                    "action": action, "id": item_id, "ids": list(self.s.firewall._load())
                }])
        self.commit({**self.state, "pending": pending})
        response = None
        try:
            response = dispatch(request)
            if not response.get("ok"):
                self.recover()
                return response
            self.record_edit(request, response, selected, base, original)
            self.commit(state)
            return response
        except Exception as exc:
            try:
                self.recover()
            except Exception as recovery:
                raise RuntimeError(f"{exc}. {recovery}") from exc
            if response and response.get("ok") and action in {"firewall.create", "firewall.delete"}:
                return response
            raise

    def record_edit(self, request, response, selected, base, original):
        action = request["action"]
        group = action.split(".")[0]
        if group == "rules":
            for k, value in self.rules().items():
                if original[k] != value:
                    if k in selected:
                        selected[k] = value
                    elif k in base:
                        base[k] = value
        elif group == "settings":
            if self.monitor() == original:
                return
            if "monitoring" in selected:
                selected["monitoring"] = self.monitor()
            elif "monitoring" in base:
                base["monitoring"] = self.monitor()
        else:
            if group == "startup":
                entry = startup_entry({**request["item"], **response["data"]})
            elif action == "firewall.delete":
                entry = {"id": request["id"]}
            else:
                entry = safe_record(response["data"], FW_FIELDS)
            for container in (selected, base):
                if group not in container:
                    continue
                records = by_id(container[group])
                if action == "firewall.delete":
                    records.pop(entry["id"], None)
                elif entry["id"] in records or (container is selected and action == "firewall.create"):
                    if container is selected:
                        # Exact matches did not require a write at activation time.
                        # Remember their original state on the first manual edit.
                        if action == "firewall.create":
                            original = dict(entry, enabled=False)
                        if original:
                            stored = by_id(base.get(group, []))
                            stored.setdefault(entry["id"], original)
                            base[group] = list(stored.values())
                    records[entry["id"]] = entry
                else:
                    continue
                container[group] = list(records.values())
                if action != "firewall.delete":
                    break

    def ensure_ready(self):
        if self.state.get("pending"):
            raise ValueError("Переход прерван. Откройте меню пресетов и восстановите настройки.")

    def handle(self, request):
        action = request["action"]
        if action == "presets.list":
            return self.public()
        if action == "presets.recover":
            return self.recover()
        self.ensure_ready()
        if action == "presets.capture":
            return self.capture(request.get("keys", KEYS))
        if request.get("revision", digest(self.state)) != digest(self.state):
            raise ValueError("Список пресетов изменился. Откройте его заново.")
        if action == "presets.preview":
            return self.plan(request)[1]
        if action == "presets.apply":
            return self.apply(request)
        if action == "presets.save":
            profile = self.draft(request["draft"])
            if profile["id"] == self.state["active_id"]:
                raise ValueError("Для активного пресета требуется предпросмотр.")
            self.profiles[profile["id"]] = profile
        elif action == "presets.delete":
            ident = request["id"]
            if ident == self.state["active_id"] or ident not in self.profiles:
                raise ValueError("Выберите неактивный пресет.")
            del self.profiles[ident]
        else:
            raise ValueError("Неизвестная операция с пресетами.")
        self.commit({**self.state, "presets": list(self.profiles.values())})
        result = self.public()
        if action == "presets.save":
            result["saved_id"] = profile["id"]
        return result
