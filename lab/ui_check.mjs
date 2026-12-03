// Drives the real pages in headless Chrome (DevTools protocol, no extra packages) against
// the demo server with the example policy: lab/demo.py (deploy/policy.toml, port 5055). Usage: node lab/ui_check.mjs [base] [shots-dir]
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const BASE = process.argv[2] || "http://127.0.0.1:5055";
const SHOTS = process.argv[3] || "";
const PORT = 20000 + Math.floor(Math.random() * 20000);
const chrome = spawn("google-chrome", ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
  "--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows",
  // Headless Chrome 157.0.8103.38 crashes the renderer on the page that follows a form
  // POST (it does with an empty page script too: not this project's code); without the
  // JIT it does not.
  "--js-flags=--jitless",
  `--remote-debugging-port=${PORT}`, `--user-data-dir=${mkdtempSync(join(tmpdir(), "vpnp-ui-"))}`, "--window-size=1440,1200", "about:blank"],
  { stdio: "ignore" });
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => { chrome.kill("SIGKILL"); process.exit(2); });
process.on("exit", () => { try { chrome.kill("SIGKILL"); } catch {} });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let pass = 0, fail = 0;
const ok = (what, cond, extra = "") => { if (cond) { pass++; console.log("  ok   ", what); } else { fail++; console.log("  FAIL ", what, extra); } };

async function main() {
  let ver;
  for (let i = 0; i < 50 && !ver; i++) { try { ver = await (await fetch(`http://127.0.0.1:${PORT}/json/version`)).json(); } catch { await sleep(200); } }
  const tabs = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
  const tab = tabs.find((t) => t.type === "page");
  const ws = new WebSocket(tab.webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener("open", r, { once: true }));
  let id = 0; const waiting = new Map(); const events = [];
  ws.addEventListener("message", (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && waiting.has(msg.id)) { waiting.get(msg.id)(msg); waiting.delete(msg.id); } else events.push(msg);
  });
  const send = (method, params = {}) => new Promise((r) => {
    const i = ++id;
    const t = setTimeout(() => { waiting.delete(i); r({ error: { message: `timeout: ${method}` } }); }, 15000);
    waiting.set(i, (m) => { clearTimeout(t); r(m); });
    ws.send(JSON.stringify({ id: i, method, params }));
  });
  const evaluate = async (expr) => (await send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: true })).result?.result?.value;
  const go = async (url) => { await send("Page.navigate", { url }); await waitLoad(); };
  const waitLoad = async () => { for (let i = 0; i < 60; i++) { await sleep(150); if (await evaluate("document.readyState") === "complete") return; } };
  const shot = async (name) => {
    if (!SHOTS) return;
    const r = await send("Page.captureScreenshot", { format: "png" });
    if (r.result) writeFileSync(join(SHOTS, name + ".png"), Buffer.from(r.result.data, "base64"));
    else console.log("  (screenshot failed:", JSON.stringify(r.error), ")");
  };
  await send("Page.enable"); await send("Runtime.enable"); await send("Page.bringToFront");
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 1200, deviceScaleFactor: 1, mobile: false });

  const label = () => evaluate("document.querySelector('[data-breadth-label]').textContent");
  const set = (sel, value, i = 0) => evaluate(`(() => { const e = document.querySelectorAll(${JSON.stringify(sel)})[${i}]; e.value = ${JSON.stringify(value)};
    e.dispatchEvent(new Event('input', {bubbles: true})); e.dispatchEvent(new Event('change', {bubbles: true})); return true; })()`);
  const click = (sel, i = 0) => evaluate(`(() => { document.querySelectorAll(${JSON.stringify(sel)})[${i}].click(); return true; })()`);

  console.log("issue page: live preview");
  await go(BASE + "/");
  ok("no console errors on load", !events.some((e) => e.method === "Runtime.exceptionThrown"));
  ok("starts with one empty row, nothing chosen", await evaluate("document.querySelectorAll('[data-row]').length") === 1 && await label() === "Chưa chọn");
  await click('[data-preset="full"]');
  ok("preset Toàn quyền: label", await label() === "Toàn quyền");
  ok("preset Toàn quyền: rows hidden", await evaluate("document.querySelector('[data-targets]').hidden") === true);
  ok("preset Toàn quyền: 8 hours", await evaluate("document.querySelector('[data-amount]').value") === "8" &&
     await evaluate("document.querySelector('[data-unit]:checked').value") === "h");
  ok("chips above 30 days disabled", await evaluate("[...document.querySelectorAll('[data-quick] [data-hours]')].filter(c => c.disabled).map(c => c.dataset.hours).join()") === "2160,8760");
  await click('[data-preset="web-app"]');
  ok("preset web: Hẹp", await label() === "Hẹp");
  ok("preset web: one filled row", await evaluate("document.querySelectorAll('[data-row]').length") === 1 &&
     await evaluate("document.querySelector('[name=t_name]').value") === "app.lan");
  ok("preset web: pressed", await evaluate("document.querySelector('[data-preset=\"web-app\"]').getAttribute('aria-pressed')") === "true");
  await set("[name=t_ports]", "");
  ok("empty ports -> Rộng", await label() === "Rộng");
  ok("editing clears the preset mark", await evaluate("document.querySelector('[data-preset-field]').value") === "");
  ok("180 days over the 90-day limit is flagged", await evaluate("document.querySelector('[data-limit-note]').classList.contains('over')"));
  await set("[name=t_ports]", "443");
  await click("[data-add]");
  ok("add row", await evaluate("document.querySelectorAll('[data-row]').length") === 2);
  await set("[name=t_addr]", "192.168.1.10", 1); await set("[name=t_ports]", "22", 1);
  ok("two hosts with ports: Hẹp", await label() === "Hẹp");
  await set("[name=t_ports]", "1-65535", 1);
  ok("every port as a range is not narrow", await label() === "Rộng");
  await set("[name=t_ports]", "22", 1);
  ok("preview lists both + blocked", await evaluate("document.querySelectorAll('[data-reach] li').length") === 3);
  await set("[name=t_proto]", "all", 1);
  ok("protocol 'all' makes the ports field read-only (still submitted)", await evaluate("document.querySelectorAll('[name=t_ports]')[1].readOnly") === true &&
     await evaluate("document.querySelectorAll('[name=t_ports]')[1].disabled") === false);
  ok("... and makes it Rộng", await label() === "Rộng");
  await set("[name=t_proto]", "tcp", 1); await set("[name=t_ports]", "22", 1);
  await click("[data-internet]");
  ok("Internet switch -> Rất rộng", await label() === "Rất rộng");
  ok("facts say Internet via VPN", await evaluate("document.querySelector('[data-inet]').textContent") === "Qua VPN");
  await click("[data-internet]");
  await click("[data-remove]", 1);
  ok("remove row", await evaluate("document.querySelectorAll('[data-row]').length") === 1);
  await click('[data-quick] [data-hours="720"]');
  ok("quick 30 days", await evaluate("document.querySelector('[data-amount]').value") === "30");
  await shot("ui-index-filled");

  console.log("issue page: errors come back next to the row");
  await set("#client_name", "nguyen van a");
  await set("[name=t_addr]", "10.9.9.9");
  ok("out-of-scope address shown as refused in the preview", await evaluate("document.querySelectorAll('[data-reach] li.outside').length") === 1);
  ok("... and does not count for the breadth", await label() === "Chưa chọn");
  await evaluate("document.querySelector('[data-builder]').submit(); true");
  await sleep(300); await waitLoad();
  ok("name error shown", (await evaluate("document.body.innerText")).includes("chỉ gồm chữ không dấu"));
  ok("row error shown", (await evaluate("document.querySelector('.target.has-error .error-text').innerText")).includes("ngoài phạm vi"));
  ok("values kept", await evaluate("document.querySelector('[name=t_addr]').value") === "10.9.9.9");
  await shot("ui-index-errors");

  console.log("issue page: create, one-time page");
  await set("#client_name", "ui_check_" + Date.now().toString().slice(-6));
  await set("[name=t_addr]", "192.168.1.26"); await set("[name=t_ports]", "443"); await set("[name=t_name]", "app.lan");
  await evaluate("document.querySelector('[data-builder]').submit(); true");
  await sleep(300); await waitLoad();
  const pw = await evaluate("document.querySelector('[data-secret]')?.textContent");
  ok("issued page shows a 12-character password", typeof pw === "string" && pw.length === 12);
  const href = await evaluate("document.querySelector('[data-download]').getAttribute('href')");
  ok("download link is a one-time token", /^\/d\/[A-Za-z0-9_-]{30,}$/.test(href || ""));
  await shot("ui-issued");
  const mlink = await evaluate("document.querySelector('[data-abs]').textContent");
  ok("owner's link is shown as a full address", mlink.startsWith(BASE + "/m/") && mlink.length > BASE.length + 40, mlink);
  ok("copy button carries the same full address",
     await evaluate("document.querySelector('[data-copy-abs]').dataset.copy") === mlink);
  const first = await fetch(BASE + href); const second = await fetch(BASE + href);
  ok("first download 200, second 410", first.status === 200 && second.status === 410);

  console.log("admin: filter");
  await go(BASE + "/admin/dashboard");
  const total = await evaluate("document.querySelectorAll('[data-row-item]').length");
  await click('[data-scope="online"]');
  const online = await evaluate("[...document.querySelectorAll('[data-row-item]')].filter(r => !r.hidden).length");
  ok("online filter narrows the table", online > 0 && online < total, `${online}/${total}`);
  await click('[data-scope="idle"]');
  const idle = await evaluate("[...document.querySelectorAll('[data-row-item]')].filter(r => !r.hidden).length");
  ok("idle filter narrows the table", idle > 0 && idle < total, `${idle}/${total}`);
  await click('[data-scope="all"]');

  console.log("admin: bulk selection");
  await click('[data-scope="online"]');
  await evaluate("(() => { const a = document.querySelector('[data-pick-all]'); a.checked = true; a.dispatchEvent(new Event('change')); return true; })()");
  const picked = await evaluate("document.querySelectorAll('[data-pick]:checked').length");
  ok("select all picks only the rows shown", picked === online, `${picked}/${online}`);
  ok("bar counts the selection", (await evaluate("document.querySelector('[data-bulk-count]').textContent")) === `Đã chọn ${online} profile`);
  await set("[data-bulk-action]", "revoke");
  ok("revoke hides the duration fields", await evaluate("document.querySelector('[data-bulk-renew]').hidden") === true);
  ok("chosen boxes belong to the bulk form", await evaluate("[...document.querySelectorAll('[data-pick]:checked')].every(c => c.form && c.form.id === 'bulk')"));
  await shot("ui-admin-bulk");
  await click('[data-scope="all"]');
  await set("[data-filter]", "zzz-nothing");
  ok("no-match message", await evaluate("document.querySelector('[data-no-match]').hidden") === false);
  console.log("admin: quick fills");
  await go(BASE + "/admin/presets");
  ok("quick fills are listed", await evaluate("document.querySelectorAll('.preset-list li').length") >= 1);
  await click("[data-preset]");
  ok("a quick fill can seed the editor", (await evaluate("document.querySelector('[name=t_addr]').value")) !== "");
  await shot("ui-admin-presets");
  ok("no console errors anywhere", !events.some((e) => e.method === "Runtime.exceptionThrown"),
     JSON.stringify(events.filter((e) => e.method === "Runtime.exceptionThrown").map((e) => e.params.exceptionDetails.exception?.description)).slice(0, 400));

  console.log(`\n${pass} passed, ${fail} failed`);
  ws.close();
}
main().catch((e) => { console.error(e); fail++; }).finally(() => { chrome.kill(); process.exit(fail ? 1 : 0); });
