"""Regression scenarios with a new service per IPC request and no Windows writes."""
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from backend.firewall import FirewallManager
from backend.service import BackendService
from backend.startup import StartupManager
from backend.storage import write_json


class RegressionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.exe = self.root / "Chat.exe"
        self.exe.touch()
        self.app = dict(name=self.exe.name, exe_path=str(self.exe))
        self.fake = SimpleNamespace(info=dict(pid=41, name=self.exe.name, exe=str(self.exe)))
        self.enterContext(patch("backend.service.psutil.process_iter", return_value=[self.fake]))
        self.enterContext(patch.object(BackendService, "terminate_process", return_value=True))
        self.sleep = self.enterContext(patch("backend.service.time.sleep"))
        self.netsh = self.enterContext(patch.object(FirewallManager, "_run_netsh"))

    def call(self, action, **payload):
        return BackendService(self.root).handle(dict(action=action, **payload))["data"]

    def save(self, **categories):
        draft = dict(name="Тест", categories=categories)
        return self.call("presets.save", draft=draft)["saved_id"]

    def switch(self, ident, **params):
        plan = self.call("presets.preview", id=ident, **params)
        self.call("presets.apply", id=ident, token=plan["token"], **params)

    def conflict(self):
        self.call("rules.upsert", **self.app)
        ident = self.save(permanent=[])
        self.switch(ident)
        self.call("rules.upsert", mode="kill_on_launch", **self.app)
        return ident

    def test_return_keeps_manual_rule_by_default(self):
        self.conflict()
        plan = self.call("presets.preview", id=None)
        self.assertEqual(plan["conflicts"][0]["mode"], "kill_on_launch")
        self.switch(None)
        self.assertIsNone(self.call("presets.list")["active_id"])
        self.assertEqual([r["mode"] for r in self.call("rules.list")], ["kill_on_launch"])

    def test_return_can_restore_original_and_delete_active_preset(self):
        self.conflict()
        old = self.call("presets.preview", id=None, remove_active=True)
        choice = {old["conflicts"][0]["id"]: "permanent"}
        with self.assertRaisesRegex(ValueError, "изменились"):
            self.call("presets.apply", id=None, remove_active=True, return_modes=choice, token=old["token"])
        self.switch(None, remove_active=True, return_modes=choice)
        self.assertEqual(self.call("presets.list")["presets"], [])
        self.assertEqual([r["mode"] for r in self.call("rules.list")], ["permanent"])

    def test_return_does_not_remove_unrelated_path_with_same_name(self):
        self.conflict()
        self.call("rules.upsert", name=self.exe.name, exe_path=str(self.root / "other" / self.exe.name),
                  mode="kill_on_launch")
        self.switch(None, return_modes={"chat.exe": "permanent"})
        self.assertCountEqual([r["mode"] for r in self.call("rules.list")], ["permanent", "kill_on_launch"])

    def test_legacy_mode_switch_from_card(self):
        self.call("rules.upsert", name=self.exe.name)
        row = self.call("processes.list")[0]
        self.assertEqual(row["block_rule_exe_path"], "")
        self.call("rules.upsert", mode="kill_on_launch", **self.app)
        self.assertEqual(len(self.call("rules.list")), 1)
        self.call("rules.delete", **self.app)
        self.assertFalse(self.call("processes.list")[0]["is_blocked"])

    def test_session_total_survives_requests_but_not_host_restart(self):
        self.call("rules.upsert", **self.app)
        with patch.object(BackendService, "_session_id", return_value="first"):
            self.call("processes.enforce")
            self.assertEqual(self.call("processes.enforce")["terminated"], 1)
            self.assertEqual(self.call("processes.snapshot")["statistics"]["session_terminated"], 2)
        with patch.object(BackendService, "_session_id", return_value="second"):
            self.assertEqual(self.call("processes.statistics")["session_terminated"], 0)
            self.assertEqual(self.call("rules.list")[0]["kill_count"], 2)

    def test_cpu_samples_all_processes_over_one_interval(self):
        self.fake.info["cpu_percent"] = 0
        self.fake.cpu_percent = Mock(return_value=52.25)
        other = SimpleNamespace(info=dict(self.fake.info, pid=42), cpu_percent=Mock(return_value=15.1))
        with patch("backend.service.psutil.process_iter", return_value=[self.fake, other]):
            rows = self.call("processes.list")
        self.sleep.assert_called_once()
        self.assertEqual([r["cpu_percent"] for r in rows], [52.2, 15.1])

    def test_corrupt_rules_never_overwritten(self):
        file = self.root / "blocked.json"
        for original in ('[{"name":"Existing.exe"},', '{}', '[{"name":"A","enabled":"false"}]',
                         '[{"name":"A"},{"name":"a"}]', '[{"name":"A"},42]'):
            with self.subTest(original=original):
                file.write_text(original, encoding="utf-8")
                for action in ("rules.upsert", "rules.toggle", "rules.delete", "processes.enforce"):
                    with self.assertRaisesRegex(ValueError, "blocked.json"):
                        self.call(action, **self.app)
                self.assertEqual(file.read_text(encoding="utf-8"), original)

    def test_journal_failure_prevents_edit(self):
        self.switch(self.save(permanent=[]))
        with patch("backend.presets.write_json", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.call("rules.upsert", **self.app)
        self.assertEqual(self.call("rules.list"), [])

    @staticmethod
    def fail_final_write():
        # Persist the undo log but fail to commit the changed preset.
        def write(path, state):
            if "pending" not in state:
                raise OSError("disk full")
            write_json(path, state)
        return patch("backend.presets.write_json", side_effect=write)

    def test_failed_final_write_rolls_back_and_blocks_until_recovery(self):
        self.switch(self.save(permanent=[]))
        with self.fail_final_write(), self.assertRaisesRegex(RuntimeError, "disk full"):
            self.call("rules.upsert", **self.app)
        self.assertEqual(self.call("rules.list"), [])
        self.assertTrue(self.call("presets.list")["pending"])
        with self.assertRaises(ValueError):
            self.call("processes.enforce")
        self.assertFalse(self.call("presets.recover")["pending"])
        self.assertEqual(self.call("presets.list")["presets"][0]["categories"]["permanent"], [])

    def test_monitoring_edit_rolls_back_without_storing_private_data(self):
        config = self.call("presets.capture", keys=["monitoring"])
        self.switch(self.save(**config))
        with self.fail_final_write(), self.assertRaisesRegex(RuntimeError, "disk full"):
            self.call("settings.set", values={"scan_interval_sec": 600, "groq_model": "private model"})
        self.call("presets.recover")
        self.assertEqual(self.call("presets.capture", keys=["monitoring"]), config)
        self.assertNotIn("private model", (self.root / "presets.json").read_text(encoding="utf-8"))

    def test_firewall_display_after_external_change_matches_preset(self):
        manager = FirewallManager(self.root)
        original = manager._record(dict(program=str(self.exe)), "abc", "V.E.R.A. Firewall #abc")
        manager._save({"abc": original})
        live = dict(original, enabled=False)
        with patch.object(FirewallManager, "observed", side_effect=lambda: [live.copy()]):
            data = self.call("presets.capture", keys=["firewall"])
            self.switch(self.save(**data))
            self.assertFalse(self.call("firewall.list")[0]["enabled"])
            self.assertFalse(manager.list()[0]["enabled"])
            self.netsh.assert_not_called()

    def test_firewall_membership_recovers_after_index_write(self):
        self.switch(self.save(firewall=[]))
        with self.fail_final_write(), self.assertRaisesRegex(RuntimeError, "disk full"):
            self.call("firewall.create", values={"program": str(self.exe)})
        result = self.call("presets.recover")
        record, = result["presets"][0]["categories"]["firewall"]
        with self.fail_final_write(), self.assertRaisesRegex(RuntimeError, "disk full"):
            self.call("firewall.delete", id=record["id"])
        result = self.call("presets.recover")
        self.assertEqual(result["presets"][0]["categories"]["firewall"], [])
        self.assertEqual(self.netsh.call_count, 2)

    def test_registry_value_type_survives_pause_and_resume(self):
        registry = Mock(HKEY_CURRENT_USER="test", REG_SZ=1, REG_EXPAND_SZ=2, KEY_READ=1, KEY_SET_VALUE=2)
        key = StartupManager.RUN_KEY
        original = (r"%LOCALAPPDATA%\Chat\Chat.exe", registry.REG_EXPAND_SZ)
        rows = {(key, "Chat"): original}
        registry.OpenKey.side_effect = lambda hive, k, *_: nullcontext(k)
        registry.CreateKey.side_effect = lambda hive, k: nullcontext(k)
        registry.QueryValueEx.side_effect = lambda k, n: rows[k, n]
        registry.SetValueEx.side_effect = lambda k, n, _, kind, val: rows.update({(k, n): (val, kind)})
        registry.DeleteValue.side_effect = lambda k, n: rows.pop((k, n))
        item = dict(source="HKCU", name="Chat", target_path=original[0], raw_key="Chat", status="active")
        with patch("backend.startup.winreg", registry):
            self.call("startup.toggle", item=item)
            self.call("startup.toggle", item=dict(item, status="paused"))
        self.assertEqual(rows[(key, "Chat")], original)
