"""Small, dependency-light JSON backend for the Tauri migration.

The legacy PyQt application owns both widgets and business logic.  This module
is deliberately UI-free so it can be packaged as a Tauri sidecar and reused by
tests.  Each invocation handles one JSON request and prints one JSON response.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import psutil

from backend.signature_verifier import STATUS_VERIFIED, verify_executable_signature
from backend.network import list_connections, public_ip
from backend.settings_store import SettingsStore
from backend.startup import StartupManager
from backend.assistant import cached_description, chat, describe
from backend.firewall import FirewallManager
from backend.windows_icons import process_icons
from backend.storage import write_json
from backend.presets import Presets, MUTATIONS


DATA_DIR_ENV = "VERA_DATA_DIR"
LEGACY_DATA_DIR_ENV = "KRISTINA_DATA_DIR"
DEFAULT_DATA_DIR = Path.home() / ".vera"
LEGACY_DATA_DIR = Path.home() / ".kristina_helper"
VERA_DESCRIPTION = "V.E.R.A. — доверенный компонент приложения, который обеспечивает защиту и управление процессами."
VERA_PROCESS_NAMES = {
    "vera.exe", "vera-desktop.exe", "vera-backend.exe",
    "vera-backend-x86_64-pc-windows-msvc.exe",
}


def resolve_data_dir() -> Path:
    """Always create V.E.R.A. data; migrate legacy files once when needed."""
    if configured := os.environ.get(DATA_DIR_ENV):
        return Path(configured)
    if legacy_configured := os.environ.get(LEGACY_DATA_DIR_ENV):
        return Path(legacy_configured)
    return DEFAULT_DATA_DIR


@dataclass
class BlockRule:
    name: str
    enabled: bool = True
    kill_count: int = 0
    mode: str = "permanent"
    exe_path: str = ""


class BackendService:
    """JSON-backed process and block-rule operations with no GUI dependency."""

    make_rule = BlockRule

    def __init__(self, data_dir: Path | None = None):
        self.data_dir = data_dir or resolve_data_dir()
        self._migrate_legacy_data()
        self.rules_path = self.data_dir / "blocked.json"
        self.settings = SettingsStore(self.data_dir)
        self.firewall = FirewallManager(self.data_dir)
        self.session_path = self.data_dir / "session-stats.json"

    @staticmethod
    def _session_id() -> str:
        # The desktop host owns the session. Its child changes on each request.
        # Include creation time so PID reuse cannot revive a previous session.
        parent = os.getppid()
        try:
            return f"{parent}:{psutil.Process(parent).create_time()}"
        except (OSError, psutil.Error):
            return str(parent)

    def _session_total(self, increment: int = 0) -> int:
        owner = self._session_id()
        total = 0
        try:
            saved = json.loads(self.session_path.read_text(encoding="utf-8"))
            if isinstance(saved, dict) and saved.get("owner") == owner:
                total = max(0, int(saved["terminated"]))
        except (OSError, KeyError, ValueError, TypeError, OverflowError):
            pass
        if increment:
            total += increment
            try:
                write_json(self.session_path, {"owner": owner, "terminated": total})
            except OSError as exc:
                # A statistics error must not repeat a completed launch cycle.
                print(f"Не удалось сохранить счётчик сеанса: {exc}", file=sys.stderr)
        return total

    @staticmethod
    def _normal_path(path: str) -> str:
        return os.path.normcase(os.path.abspath(str(path))) if path else ""

    def is_vera_process(self, name: str, exe_path: str = "") -> bool:
        """Identify V.E.R.A.'s own desktop and sidecar processes.

        This check intentionally lives in the service, rather than only in the
        UI: requests can also arrive from the process monitor or IPC callers.
        """
        app_path = self._normal_path(os.environ.get("VERA_APP_EXE", ""))
        process_path = self._normal_path(exe_path)
        if app_path and process_path == app_path:
            return True
        executable_name = Path(exe_path or name).name.lower()
        return executable_name in VERA_PROCESS_NAMES

    def _ensure_not_vera_process(self, name: str, exe_path: str = "") -> None:
        if self.is_vera_process(name, exe_path):
            raise ValueError("Процессы V.E.R.A. защищены: их нельзя завершить или заблокировать.")

    def _ensure_not_vera_firewall_target(self, values: dict[str, Any]) -> None:
        program = str(values.get("program") or "")
        self._ensure_not_vera_process(Path(program).name, program)

    def _migrate_legacy_data(self) -> None:
        """Copy only known data files; never make old data the active location."""
        if self.data_dir != DEFAULT_DATA_DIR or not LEGACY_DATA_DIR.is_dir():
            return
        self.data_dir.mkdir(parents=True, exist_ok=True)
        for name in ("blocked.json", "settings.json", "descriptions.json"):
            target, source = self.data_dir / name, LEGACY_DATA_DIR / name
            if source.is_file() and not target.exists():
                try: shutil.copy2(source, target)
                except OSError: pass

    @staticmethod
    def rule_key(name: str, exe_path: str = "") -> str:
        name_key = str(name or "").strip().lower()
        path_key = str(exe_path or "").strip().lower()
        return f"{name_key}|{path_key}" if path_key else name_key

    def _load_rules(self, *, strict: bool = True) -> dict[str, BlockRule]:
        try:
            raw_rules = json.loads(self.rules_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            if strict:
                raise ValueError("Не удалось прочитать blocked.json. Данные не изменены.") from exc
            return {}

        rules: dict[str, BlockRule] = {}
        if not isinstance(raw_rules, list):
            if strict:
                raise ValueError("Ожидается список правил в blocked.json.")
            return rules
        for raw in raw_rules:
            if (not isinstance(raw, dict) or not isinstance(raw.get("name"), str)
                    or not raw["name"].strip() or not isinstance(raw.get("exe_path") or "", str)
                    or raw.get("mode", "permanent") not in ("permanent", "kill_on_launch")
                    or not isinstance(raw.get("enabled", True), bool)
                    or not str(raw.get("kill_count", 0)).isdecimal()):
                if strict:
                    raise ValueError("Обнаружена повреждённая запись в blocked.json.")
                continue
            rule = BlockRule(
                name=str(raw["name"]),
                enabled=bool(raw.get("enabled", True)),
                kill_count=max(0, int(raw.get("kill_count", 0))),
                mode="kill_on_launch" if raw.get("mode") == "kill_on_launch" else "permanent",
                exe_path=str(raw.get("exe_path") or ""),
            )
            key = self.rule_key(rule.name, rule.exe_path)
            if strict and key in rules:
                raise ValueError("Обнаружены повторяющиеся правила в blocked.json.")
            rules[key] = rule
        return rules

    def _save_rules(self, rules: dict[str, BlockRule]) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        payload = [asdict(rule) for rule in sorted(rules.values(), key=lambda item: item.name.lower())]
        write_json(self.rules_path, payload)

    def list_rules(self) -> list[dict[str, Any]]:
        descriptions_path = self.data_dir / "descriptions.json"
        rules: list[dict[str, Any]] = []
        for rule in self._load_rules().values():
            item = asdict(rule)
            description = cached_description(descriptions_path, rule.name, rule.exe_path) or {}
            item["description"] = str(description.get("description") or "")
            item["description_status"] = str(description.get("status") or "unknown")
            rules.append(item)
        return rules

    def list_processes(self) -> list[dict[str, Any]]:
        rules = self._load_rules()
        descriptions_path = self.data_dir / "descriptions.json"
        processes: list[dict[str, Any]] = []
        # process_iter primes the non-blocking CPU measurement for every PID.
        # Share a single sampling interval across the entire table.
        rows = list(psutil.process_iter(["pid", "name", "exe", "status", "cpu_percent", "memory_info"]))
        if rows:
            time.sleep(0.15)
        for process in rows:
            try:
                info = process.info
                cpu = info.get("cpu_percent")
                if cpu is not None and hasattr(process, "cpu_percent"):
                    try:
                        cpu = process.cpu_percent()
                    except (psutil.AccessDenied, OSError):
                        cpu = None
                name = str(info.get("name") or "")
                exe_path = str(info.get("exe") or "")
                exact_rule = rules.get(self.rule_key(name, exe_path))
                rule = exact_rule or rules.get(self.rule_key(name))
                memory = info.get("memory_info")
                description = cached_description(descriptions_path, name, exe_path) or {}
                is_vera = self.is_vera_process(name, exe_path)
                processes.append(
                    {
                        "pid": int(info["pid"]),
                        "name": name or "System process",
                        "exe": exe_path,
                        "status": str(info.get("status") or ""),
                        "cpu_percent": round(float(cpu or 0), 1),
                        "memory_mb": round((memory.rss / 1024 / 1024) if memory else 0, 1),
                        "is_blocked": bool(rule and rule.enabled) and not is_vera,
                        # The frontend needs the policy to distinguish the two
                        # rule types; a boolean alone loses that information.
                        "block_mode": rule.mode if rule and rule.enabled and not is_vera else "",
                        # Reuse the matching rule key when a user changes its
                        # mode.  This preserves migrated name-only rules.
                        "block_rule_exe_path": rule.exe_path if rule and not is_vera else None,
                        # Signature verification is deferred until this row is visible in the UI.
                        "security_status": "verified" if is_vera else "unchecked",
                        "description": VERA_DESCRIPTION if is_vera else description.get("description", ""),
                        "description_status": "verified" if is_vera else description.get("status", "unknown"),
                        "is_vera_process": is_vera,
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
        return sorted(processes, key=lambda item: (item["name"].lower(), item["pid"]))

    def verify_process_signatures(self, processes: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Verify a small, visible batch without delaying the process snapshot."""
        verified: list[dict[str, Any]] = []
        for process in processes[:32]:
            if not isinstance(process, dict):
                continue
            exe_path = str(process.get("exe") or "")
            try:
                pid = int(process.get("pid") or 0)
            except (TypeError, ValueError):
                pid = 0
            signature = verify_executable_signature(exe_path)
            verified.append(
                {
                    "pid": pid,
                    "exe": exe_path,
                    "security_status": "verified" if signature.status == STATUS_VERIFIED else "unknown",
                }
            )
        return verified

    def upsert_rule(self, name: str, mode: str = "permanent", exe_path: str = "") -> dict[str, Any]:
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("У правила должно быть имя процесса.")
        self._ensure_not_vera_process(clean_name, exe_path)
        rules = self._load_rules()
        key = self.rule_key(clean_name, exe_path)
        if key not in rules and self.rule_key(clean_name) in rules:
            # Older clients send the process path even for name-only rules.
            key = self.rule_key(clean_name)
        rule = rules.get(key) or BlockRule(name=clean_name, exe_path=str(exe_path or ""))
        rule.enabled = True
        rule.mode = "kill_on_launch" if mode == "kill_on_launch" else "permanent"
        rules[key] = rule
        self._save_rules(rules)
        return asdict(rule)

    def toggle_rule(self, name: str, exe_path: str = "") -> dict[str, Any]:
        self._ensure_not_vera_process(name, exe_path)
        rules = self._load_rules()
        rule = rules.get(self.rule_key(name, exe_path)) or rules.get(self.rule_key(name))
        if rule is None:
            raise ValueError("Правило не найдено.")
        rule.enabled = not rule.enabled
        rules[self.rule_key(rule.name, rule.exe_path)] = rule
        self._save_rules(rules)
        return asdict(rule)

    def delete_rule(self, name: str, exe_path: str = "") -> bool:
        rules = self._load_rules()
        key = self.rule_key(name, exe_path)
        if key not in rules:
            key = self.rule_key(name)
        if key not in rules:
            return False
        del rules[key]
        self._save_rules(rules)
        return True

    def terminate_process(self, pid: int, name: str = "", exe_path: str = "") -> bool:
        if pid <= 0:
            raise ValueError("Некорректный PID.")
        try:
            process = psutil.Process(pid)
            if name and process.name().lower() != name.lower():
                raise ValueError("PID уже принадлежит другому процессу.")
            if exe_path and os.path.normcase(process.exe()) != os.path.normcase(exe_path):
                raise ValueError("Путь процесса изменился до завершения.")
            self._ensure_not_vera_process(process.name(), process.exe())
            process.terminate()
            try:
                process.wait(timeout=3)
            except psutil.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
            return True
        except psutil.NoSuchProcess:
            return False
        except (psutil.AccessDenied, psutil.TimeoutExpired) as exc:
            raise ValueError(f"Не удалось завершить процесс: {exc}") from exc

    def enforce_processes(self, launch_cycle: bool = False) -> dict[str, int]:
        """Enforce matching rules with a PID/name/path revalidation immediately before kill."""
        rules = self._load_rules()
        killed = 0
        for process in psutil.process_iter(["pid", "name", "exe"]):
            try:
                info = process.info
                pid = int(info["pid"])
                name = str(info.get("name") or "") or "System process"
                exe_path = str(info.get("exe") or "")
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, TypeError, ValueError):
                continue

            rule = rules.get(self.rule_key(name, exe_path)) or rules.get(self.rule_key(name))
            if not rule or not rule.enabled or (rule.mode == "kill_on_launch" and not launch_cycle):
                continue
            if self.is_vera_process(name, exe_path):
                continue
            try:
                if self.terminate_process(pid, name, exe_path):
                    killed += 1
                    rule.kill_count += 1
            except ValueError:
                continue
        if killed:
            self._save_rules(rules)
        return {"terminated": killed, "session_terminated": self._session_total(killed)}

    def statistics(self) -> dict[str, int]:
        return self._statistics_for(self.list_processes())

    def _statistics_for(self, processes: list[dict[str, Any]]) -> dict[str, int]:
        """Build dashboard metrics from an already-collected process snapshot."""
        rules = self._load_rules().values()
        return {"total_processes": len(processes), "active_rules": sum(1 for x in rules if x.enabled), "active_blocked_processes": sum(1 for x in processes if x["is_blocked"]), "session_terminated": self._session_total()}

    def process_snapshot(self) -> dict[str, Any]:
        """Collect the process table and its metrics in one expensive scan."""
        processes = self.list_processes()
        return {"processes": processes, "statistics": self._statistics_for(processes)}

    def test_provider(self, provider: str) -> dict[str, str]:
        """Verify the saved key with a tiny real request without exposing it."""
        selected = provider if provider in {"gemini", "groq"} else self.settings.public().get("provider", "gemini")
        configured = self.settings.public().get("provider", "gemini")
        if selected != configured:
            raise ValueError("Сначала сохраните выбранного AI-провайдера.")
        result = chat(self.settings, [], "Ответь ровно: OK")
        return {"provider": selected, "model": str(result.get("model") or ""), "status": "ok"}

    def handle(self, request: dict[str, Any]) -> dict[str, Any]:
        action = request.get("action", "")
        if action.startswith("presets."):
            return {"ok": True, "data": Presets(self).handle(request)}
        if action in MUTATIONS and (self.data_dir / "presets.json").exists():
            return Presets(self).track(request, self._handle)
        return self._handle(request)

    def _handle(self, request: dict[str, Any]) -> dict[str, Any]:
        action = request.get("action")
        if action == "health":
            return {"ok": True, "data": {"service": "vera-backend", "version": 1}}
        if action == "processes.list":
            return {"ok": True, "data": self.list_processes()}
        if action == "processes.snapshot":
            return {"ok": True, "data": self.process_snapshot()}
        if action == "processes.verify_signatures":
            return {"ok": True, "data": self.verify_process_signatures(list(request.get("processes") or []))}
        if action == "processes.icons":
            # Icons are extracted only for the visible, bounded UI batch.
            # Doing it while collecting every process would slow each refresh.
            return {"ok": True, "data": process_icons(list(request.get("processes") or []), self.data_dir / "icon-cache")}
        if action == "rules.list":
            return {"ok": True, "data": self.list_rules()}
        if action == "rules.upsert":
            return {"ok": True, "data": self.upsert_rule(request.get("name", ""), request.get("mode", "permanent"), request.get("exe_path", ""))}
        if action == "rules.toggle":
            return {"ok": True, "data": self.toggle_rule(request.get("name", ""), request.get("exe_path", ""))}
        if action == "rules.delete":
            return {"ok": True, "data": self.delete_rule(request.get("name", ""), request.get("exe_path", ""))}
        if action == "process.terminate":
            return {"ok": True, "data": self.terminate_process(int(request.get("pid", 0)), request.get("name", ""), request.get("exe_path", ""))}
        if action == "processes.enforce":
            return {"ok": True, "data": self.enforce_processes(bool(request.get("launch_cycle", False)))}
        if action == "processes.statistics":
            return {"ok": True, "data": self.statistics()}
        if action == "network.list":
            return {"ok": True, "data": list_connections()}
        if action == "network.public_ip":
            return {"ok": True, "data": public_ip()}
        if action == "network.snapshot":
            # Keep network collection in one sidecar request.  The desktop
            # shell otherwise starts independent Python processes for socket
            # scanning and external-IP lookup at the same time.
            return {"ok": True, "data": {"connections": list_connections(), "public_ip": public_ip()}}
        if action == "firewall.list":
            return {"ok": True, "data": self.firewall.refresh()}
        if action == "firewall.create":
            self._ensure_not_vera_firewall_target(dict(request.get("values") or {}))
            return {"ok": True, "data": self.firewall.create(dict(request.get("values") or {}))}
        if action == "firewall.update":
            self._ensure_not_vera_firewall_target(dict(request.get("values") or {}))
            return {"ok": True, "data": self.firewall.update(str(request.get("id") or ""), dict(request.get("values") or {}))}
        if action == "firewall.toggle":
            firewall_rule = next((rule for rule in self.firewall.refresh() if rule["id"] == request.get("id")), None)
            if not firewall_rule:
                raise ValueError("Правило Firewall не найдено в Windows.")
            self._ensure_not_vera_firewall_target(firewall_rule)
            return {"ok": True, "data": self.firewall.toggle(str(request.get("id") or ""))}
        if action == "firewall.delete":
            return {"ok": True, "data": self.firewall.delete(str(request.get("id") or ""))}
        if action == "startup.list":
            return {"ok": True, "data": StartupManager.list()}
        if action == "startup.toggle":
            return {"ok": True, "data": StartupManager.toggle(dict(request.get("item") or {}))}
        if action == "app_autostart.get":
            return {"ok": True, "data": {"enabled": StartupManager.app_autostart()}}
        if action == "app_autostart.set":
            return {"ok": True, "data": {"enabled": StartupManager.app_autostart(bool(request.get("enabled")), str(request.get("command") or ""))}}
        if action == "settings.get":
            return {"ok": True, "data": self.settings.public()}
        if action == "settings.set":
            return {"ok": True, "data": self.settings.set(dict(request.get("values") or {}))}
        if action == "settings.test_provider":
            return {"ok": True, "data": self.test_provider(str(request.get("provider") or ""))}
        if action == "assistant.chat":
            return {"ok": True, "data": chat(self.settings, list(request.get("history") or []), str(request.get("message") or ""))}
        if action == "process.describe":
            return {"ok": True, "data": describe(self.settings, self.data_dir / "descriptions.json", str(request.get("name") or ""), str(request.get("exe_path") or ""), str(request.get("security_status") or "unknown"), bool(request.get("force")))}
        raise ValueError("Неизвестная команда backend-а.")


def main() -> int:
    # The Tauri host decodes the sidecar protocol as UTF-8.  Windows console
    # defaults can otherwise encode Russian messages as a legacy code page.
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="strict")
    except AttributeError:
        pass
    parser = argparse.ArgumentParser(description="V.E.R.A. Tauri backend")
    parser.add_argument("--request", required=True, help="One JSON request, or - for UTF-8 stdin")
    args = parser.parse_args()
    try:
        body = sys.stdin.buffer.read().decode("utf-8") if args.request == "-" else args.request
        response = BackendService().handle(json.loads(body))
    except (ValueError, TypeError, KeyError, OSError, RuntimeError) as exc:
        response = {"ok": False, "error": str(exc)}
    print(json.dumps(response, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
