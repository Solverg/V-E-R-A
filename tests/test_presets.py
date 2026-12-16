"""Real JSON stores and isolated, deterministic Windows adapters."""
import json
import tempfile
import unittest
from itertools import combinations
from pathlib import Path
from unittest.mock import patch

from backend.firewall import FirewallManager
from backend.presets import KEYS, startup_entry
from backend.service import BackendService
from backend.startup import StartupManager


class PresetTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.exe = self.root / "Игры.exe"
        self.exe.touch()
        self.service = BackendService(self.root)
        self.startup = {"source": "HKCU", "name": "Chat", "status": "active",
                        "target_path": "private command line", "raw_key": "Chat", "needs_admin": False}
        self.firewall = self.service.firewall._record(
            {"program": str(self.exe), "label": "Сеть", "protocol": "tcp", "remote_port": "443"},
            "abc", "V.E.R.A. Firewall #abc")
        self.service.firewall._save({"abc": self.firewall})
        self.enterContext(patch.object(FirewallManager, "observed", side_effect=lambda: [self.firewall.copy()]))
        self.fw_change = self.enterContext(patch.object(FirewallManager, "_set_rule", side_effect=self.firewall.update))
        self.inventory = self.enterContext(patch.object(StartupManager, "list", side_effect=lambda **_: [self.startup.copy()]))
        self.start_change = self.enterContext(patch.object(StartupManager, "toggle", side_effect=self.toggle))
        self.call("rules.upsert", name="Chat.exe")
        self.call("rules.upsert", name="Steam.exe", mode="kill_on_launch")
        self.original = self.call("presets.capture")
        self.desired = {
            "permanent": [{"name": self.exe.name, "exe_path": str(self.exe), "enabled": True}],
            "kill_on_launch": [],
            "firewall": [dict(self.original["firewall"][0], enabled=False, remote_port="8080")],
            "startup": [dict(self.original["startup"][0], enabled=False)],
            "monitoring": {"monitoring_enabled": True, "scan_interval_sec": 180, "show_notifications": False},
        }

    def toggle(self, item):
        self.assertEqual(item, self.startup)
        self.startup["status"] = "paused" if item["status"] == "active" else "active"
        return {"status": self.startup["status"]}

    def call(self, action, **payload):
        return self.service.handle(dict(payload, action=action))["data"]

    def save(self, name, data):
        return self.call("presets.save", draft={"name": name, "categories": data})["saved_id"]

    def apply(self, ident, **extra):
        token = self.call("presets.preview", id=ident, **extra)["token"]
        return self.call("presets.apply", id=ident, token=token, **extra)

    def test_all_category_combinations_and_restart(self):
        self.assertEqual(self.call("presets.list")["presets"], [])
        index = 0
        for size in range(1, 6):
            for keys in combinations(KEYS, size):
                with self.subTest(keys=keys):
                    index += 1
                    data = {k: self.desired[k] for k in keys}
                    ident = self.save(f"Мой пресет {index}", data)
                    self.assertEqual(self.call("presets.capture"), self.original)
                    self.apply(ident)
                    self.service = BackendService(self.root)
                    self.assertEqual(self.call("presets.list")["active_id"], ident)
                    self.assertEqual(self.call("presets.capture"), {**self.original, **data})
                    self.apply(None)
                    self.assertEqual(self.call("presets.capture"), self.original)
        self.assertEqual(index, 31)

    def test_system_changes_idempotent_and_omissions_untouched(self):
        a = self.save("Игры", self.desired)
        b = self.save("Работа", {"permanent": []})
        self.apply(a)
        self.apply(a)
        self.apply(b)
        self.assertEqual(self.fw_change.call_count, 1)
        self.assertEqual(self.start_change.call_count, 1)
        self.assertEqual(self.call("presets.capture"), {**self.desired, "permanent": []})
        self.apply(None)
        self.assertEqual(self.call("presets.capture"), self.original)

    def test_active_edits_and_ordinary_changes_survive_return(self):
        a = self.save("Тест", {"permanent": [], "monitoring": self.desired["monitoring"]})
        self.apply(a)
        self.call("rules.upsert", name="Zoom.exe")
        self.call("rules.delete", name="Steam.exe")
        self.call("settings.set", values={"scan_interval_sec": 60, "provider": "groq"})
        self.apply(None)
        self.assertEqual(self.call("presets.capture")["kill_on_launch"], [])
        self.assertEqual(self.call("settings.get")["provider"], "groq")
        self.apply(a)
        self.assertEqual(self.call("settings.get")["scan_interval_sec"], 60)
        self.assertEqual([r["name"] for r in self.call("rules.list")], ["Zoom.exe"])

    def test_edit_duplicate_delete_and_rename(self):
        a = self.save("Работа", self.desired)
        b = self.save("Копия", self.desired)
        self.apply(a)
        draft = {"id": a, "name": "Утро", "categories": {"permanent": []}}
        with self.assertRaises(ValueError):
            self.call("presets.save", draft=draft)
        self.apply(a, draft=draft)
        self.assertEqual(self.call("presets.list")["presets"][0], draft)
        with self.assertRaises(ValueError):
            self.call("presets.delete", id=a)
        self.apply(None, remove_active=True)
        self.assertEqual(self.call("presets.list")["presets"][0]["categories"], self.desired)
        self.assertFalse(self.call("presets.delete", id=b)["presets"])

    def test_conflicting_modes_stale_preview_and_self_protection(self):
        for data in ({}, {"unknown": []}, {"monitoring": {}},
                     {"permanent": [{"name": "vera.exe", "enabled": True}]},
                     {"kill_on_launch": [{"name": "vera-backend-x86_64-pc-windows-msvc.exe", "enabled": True}]}):
            with self.assertRaises(ValueError):
                self.save("Invalid", data)
        a = self.save("Утро", {"permanent":[{"name":"steam.exe","enabled":True}]})
        with self.assertRaisesRegex(ValueError, "Конфликт"):
            self.apply(a)
        with self.assertRaises(ValueError):
            self.save(" УТРО ", self.desired)
        b = self.save("День", self.desired)
        token = self.call("presets.preview", id=b)["token"]
        self.call("rules.toggle", name="Chat.exe")
        with self.assertRaisesRegex(ValueError,"изменились"):
            self.call("presets.apply", id=b, token=token)
        self.fw_change.assert_not_called()

    def test_no_secret_or_counter_in_profile_and_restore_history(self):
        self.service.settings.data["secrets"] = {"gemini_api_key": "never copy"}
        rules = self.service._load_rules()
        rules["chat.exe"].kill_count = 7
        self.service._save_rules(rules)
        data = self.desired.copy()
        data["monitoring"] = dict(data["monitoring"], secrets={"key": "never copy"})
        a = self.save("Вечер", data)
        self.apply(a)
        serialized = (self.root / "presets.json").read_text(encoding="utf-8")
        for text in ["private command line", "never copy", "kill_count", "gemini_api_key"]:
            self.assertNotIn(text, serialized)
        self.apply(None)
        self.assertEqual(self.service._load_rules()["chat.exe"].kill_count, 7)

    def test_failed_transition_rolls_back_system_and_local_state(self):
        a = self.save("Игры", self.desired)
        with patch.object(self.service.settings, "set", side_effect=[OSError("disk full"), None]):
            with self.assertRaisesRegex(RuntimeError, "disk full"):
                self.apply(a)
        self.service = BackendService(self.root)
        self.assertEqual(self.call("presets.capture"), self.original)
        self.assertIsNone(self.call("presets.list")["active_id"])
        self.assertFalse(self.call("presets.list")["pending"])

    def test_pending_journal_blocks_enforcement_and_survives_restart(self):
        a = self.save("Игры", self.desired)
        self.start_change.side_effect = PermissionError("Отказ")
        def fail_restore(value):
            if value["enabled"]:
                raise RuntimeError("retry")
            self.firewall.update(value)
        self.fw_change.side_effect = fail_restore
        with self.assertRaisesRegex(RuntimeError, "retry"):
            self.apply(a)
        self.service = BackendService(self.root)
        self.assertTrue(self.call("presets.list")["pending"])
        with self.assertRaises(ValueError):
            self.call("processes.enforce")
        self.fw_change.side_effect = self.firewall.update
        self.call("presets.recover")
        self.assertEqual(self.call("presets.capture"), self.original)

    def test_missing_startup_does_not_target_another_command(self):
        a = self.save("Тест", {"startup":self.desired["startup"]})
        self.startup["target_path"] = "changed"
        self.assertTrue(self.call("presets.preview", id=a)["issues"])
        self.apply(a)
        self.start_change.assert_not_called()
        item = {**self.startup,"source":"FOLDER_USER","raw_key":"A.lnk"}
        self.assertEqual(startup_entry(item)["id"],startup_entry(dict(item,raw_key="A.lnk.disabled"))["id"])

    def test_damaged_state_not_silently_replaced(self):
        path = self.root / "presets.json"
        path.write_text("{",encoding="utf-8")
        with self.assertRaises(ValueError):
            self.save("Test", self.desired)
        self.assertEqual(path.read_text(), "{")

    def test_matching_system_settings_restore_after_manual_edits(self):
        ident = self.save("Обычный", {k: self.original[k] for k in ("firewall", "startup")})
        self.apply(ident)
        self.call("startup.toggle", item=self.startup.copy())
        self.call("firewall.toggle", id="abc")
        self.service = BackendService(self.root)
        stored = self.call("presets.list")["presets"][0]["categories"]
        for group in ["firewall", "startup"]:
            self.assertFalse(stored[group][0]["enabled"])
        self.apply(None)
        self.assertEqual(self.call("presets.capture"), self.original)
        self.apply(ident)
        self.assertEqual(self.call("presets.capture"), {**self.original, **stored})

    def test_admin_record_can_be_skipped_without_partial_changes(self):
        self.startup["source"] = "HKLM"
        item = dict(startup_entry(self.startup), enabled=False)
        ident = self.save("Дома", {**self.desired, "startup": [item]})
        with patch.object(StartupManager, "is_admin", return_value=False):
            plan = self.call("presets.preview", id=ident)
            self.assertEqual(plan["admin_required"], [item["id"]])
            with self.assertRaises(PermissionError):
                self.apply(ident)
            self.fw_change.assert_not_called()
            self.apply(ident, skip=plan["admin_required"])
        self.start_change.assert_not_called()
        self.assertEqual(self.call("settings.get")["scan_interval_sec"], 180)

    def test_ambiguous_backup_entries_and_other_programs_untouched(self):
        ident = self.save("Автозапуск", {"startup": self.desired["startup"]})
        self.inventory.side_effect = None
        self.inventory.return_value = [
            self.startup, dict(self.startup, status="paused", backup_key=StartupManager.LEGACY_BACKUP),
            dict(self.startup, name="Other", raw_key="Other"),
        ]
        self.assertEqual([r["name"] for r in self.call("presets.capture")["startup"]], ["Other"])
        self.assertTrue(self.call("presets.preview", id=ident)["issues"])
        self.apply(ident)
        self.start_change.assert_not_called()

    def test_presets_never_replace_corrupt_rules(self):
        ident = self.save("Тест", {"permanent": []})
        self.service.rules_path.write_text("[", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "blocked.json"):
            self.apply(ident)
        self.assertEqual(self.service.rules_path.read_text(), "[")

    def test_legacy_key_survives_monitoring_only_save(self):
        path = self.root / "settings.json"
        path.write_text(json.dumps({"gemini_api_key": "legacy-key"}), encoding="utf-8")
        self.service = BackendService(self.root)
        ident = self.save("Утро", {"monitoring": self.desired["monitoring"]})
        with patch("backend.settings_store.protect_text", return_value="encrypted"):
            self.apply(ident)
        self.service = BackendService(self.root)
        self.assertTrue(self.call("settings.get")["has_gemini_api_key"])
        for file in (path, self.root / "presets.json"):
            self.assertNotIn("legacy-key", file.read_text(encoding="utf-8"))

    def test_corrupt_settings_stop_before_windows_writes(self):
        ident = self.save("Утро", self.desired)
        path = self.root / "settings.json"
        path.write_text("{", encoding="utf-8")
        self.service = BackendService(self.root)
        with self.assertRaisesRegex(ValueError, "settings.json"):
            self.apply(ident)
        self.fw_change.assert_not_called()
        self.assertEqual(path.read_text(), "{")


class WindowsInventoryTests(unittest.TestCase):
    def test_multiple_task_declarations(self):
        task = r'''<?xml version="1.0" encoding="UTF-16"?>
            <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo><URI>\Demo</URI></RegistrationInfo>
              <Triggers><LogonTrigger/></Triggers>
              <Actions><Exec><Command>C:\demo.exe</Command></Exec></Actions>
            </Task>'''
        rows = StartupManager.parse_schtasks_xml("<Tasks>" + task + task.replace("Demo", "Other") + "</Tasks>")
        self.assertEqual([r.name for r in rows], ["Demo", "Other"])

    def test_firewall_inventory_only_reads_owned_objects(self):
        with tempfile.TemporaryDirectory() as folder:
            fw = FirewallManager(Path(folder))
            name = "V.E.R.A. Firewall #abc"
            fw._save({"abc": {"id": "abc", "system_name": name, "label": "Demo"}})
            observed = {"Name": name, "ApplicationName": "demo.exe", "Action": 0, "Direction": 2,
                        "Enabled": False, "Profiles": 2147483647, "Protocol": 6, "LocalPorts": "*",
                        "RemotePorts": "443", "RemoteAddresses": "192.0.2.1/255.255.255.255"}
            with patch("backend.firewall.subprocess.run") as run:
                run.return_value.stdout = json.dumps([observed, {"Name": "Other"}])
                [rule] = fw.observed()
            self.assertEqual(rule["remote_ip"], "192.0.2.1")
            self.assertEqual(rule["remote_port"], "443")
            self.assertEqual(rule["direction"], "outbound")
            self.assertFalse(rule["enabled"])
