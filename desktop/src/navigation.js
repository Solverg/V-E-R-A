import heart from "./icons/heartbeat.svg?raw";
import processes from "./icons/squares-four.svg?raw";
import network from "./icons/broadcast.svg?raw";
import firewall from "./icons/shield-check.svg?raw";
import startup from "./icons/rocket-launch.svg?raw";
import protection from "./icons/lock-key.svg?raw";
import blocked from "./icons/prohibit.svg?raw";
import launch from "./icons/timer.svg?raw";

const orb = '<span class="vera-orb"><span class="orb-ring"></span><span class="orb-core"></span></span>';
const pages = [
  ["assistant", "Спросить V.E.R.A.", orb],
  ["heart", "Сердце", heart],
  ["processes", "Процессы", processes],
  ["network", "Network Radar", network],
  ["firewall", "Firewall", firewall],
  ["startup", "Автозапуск", startup],
  ["protection", "Защита приложений", protection],
  ["blocked", "Блокировки", blocked],
  ["kill_on_launch", "Kill-on-Launch", launch],
];

export const navigation = pages.map(([page, label, icon]) => `
  <button type="button" class="nav" data-page="${page}">
    <span class="nav-icon" aria-hidden="true">${icon}</span>
    <span class="nav-label">${label}</span>
    ${page === "assistant" ? '<small class="nav-caption">Надёжный AI-помощник</small>' : ""}
    ${page === "heart" ? '<small class="nav-badge">CONCEPT</small>' : ""}
  </button>`).join("");
