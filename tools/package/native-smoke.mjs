// Run only from the desktop_webview_smoke integration test on a disposable runner.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { mkdtemp } from "node:fs/promises";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

assert.equal(process.env.RUNNER_ENVIRONMENT, "github-hosted");
assert.equal(process.platform, "win32");
const profile = await mkdtemp(join(process.env.RUNNER_TEMP, "nolag-qa-"));
// WebView2 does not reliably create DevToolsActivePort when passed port 0.
const reservation = createServer();
await new Promise((ok, fail) => {
  reservation.once("error", fail);
  reservation.listen(0, "127.0.0.1", ok);
});
const {port} = reservation.address();
await new Promise(ok => reservation.close(ok));
const app = spawn(resolve("apps/desktop/src-tauri/target/debug/nolag-desktop.exe"), [], {
  windowsHide: true, stdio: "ignore",
  env: { ...process.env, WEBVIEW2_USER_DATA_FOLDER: profile,
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: "--remote-debugging-address=127.0.0.1 --remote-debugging-port=" + port }
});
let socket;
async function until(label, test, limit = 12000) {
  const end = Date.now() + limit;
  while (Date.now() < end) {
    assert.equal(app.exitCode, null, "desktop exited before " + label);
    const result = await test();
    if (result) return result;
    await sleep(100);
  }
  throw Error("Timed out: " + label);
}
const watchdog = setTimeout(() => { app.kill(); process.exit(1); }, 75000);
try {
  let seen = false;
  const page = await until("embedded Tauri page", async () => {
    const pages = await fetch("http://127.0.0.1:" + port + "/json/list", {redirect: "error"})
      .then(r => r.json()).catch(() => []);
    if (!seen && pages.length) {
      seen = true;
      console.log("WebView2 target types", pages.map(p => p.type));
    }
    return pages.find(p => p.type === "page" && /^https?:\/\/tauri\.localhost\//.test(p.url));
  }, 25000);
  console.log("PASS embedded Tauri origin in WebView2");
  const endpoint = new URL(page.webSocketDebuggerUrl);
  assert.equal(endpoint.protocol, "ws:");
  assert.equal(Number(endpoint.port), port);
  assert.ok(["localhost", "127.0.0.1"].includes(endpoint.hostname));
  endpoint.hostname = "127.0.0.1";
  socket = new WebSocket(endpoint);
  await new Promise((ok, fail) => { socket.onopen = ok; socket.onerror = () => fail(Error("WebView connection")); });
  let id = 0;
  const pending = new Map();
  socket.onmessage = event => {
    const reply = JSON.parse(event.data);
    pending.get(reply.id)?.(reply);
    pending.delete(reply.id);
  };
  const call = (method, params = {}) => new Promise((ok, fail) => {
    pending.set(++id, r => r.error ? fail(Error(method + ": " + r.error.message)) : ok(r.result));
    socket.send(JSON.stringify({id, method, params}));
  });
  async function check(expression) {
    const r = await call("Runtime.evaluate", {expression, returnByValue: true});
    assert.ok(!r.exceptionDetails, "WebView assertion: " + expression);
    return r.result.value;
  }
  await until("synthetic service error", () => check(
    'document.querySelector("[role=status]")?.textContent.includes("QA fixture: service error")'));
  assert.ok(await check('!!window.__TAURI_INTERNALS__ && document.querySelectorAll(".game-card").length === 1 && document.querySelector(".game-card h3").textContent === "League of Legends"'));
  assert.ok(await check('document.body.innerText.includes("No relay sample") && !document.querySelector(".metric-card,.probe-track")'));
  console.log("PASS native League-only, synthetic IPC error, no sample or graph");
  for (const [width, height] of [[1180,760],[960,640]]) {
    await call("Emulation.setDeviceMetricsOverride", {width, height, deviceScaleFactor: 1, mobile: false});
    await until("layout " + width, () => check('innerWidth === ' + width + ' && document.documentElement.scrollWidth <= innerWidth && [...document.querySelectorAll(".bottom-connect button,.bottom-connect select")].every(el => {const r=el.getBoundingClientRect();return r.width>0 && r.left>=0 && r.right<=innerWidth+1 && r.bottom<=innerHeight+1})'));
    console.log("PASS WebView viewport", width, height);
  }
  await call("Emulation.setFocusEmulationEnabled", {enabled:true});
  const key = async (key, code) => {
    for (const type of ["rawKeyDown","keyUp"]) {
      await call("Input.dispatchKeyEvent", {type,key,code:key,windowsVirtualKeyCode:code});
    }
  };
  await check('document.querySelector("button[aria-label=League]").focus()');
  await key("Tab",9);
  assert.ok(await check('document.activeElement.matches("button[aria-label=Live]:focus-visible") && parseFloat(getComputedStyle(document.activeElement).outlineWidth)>0'));
  await key("Enter",13);
  await until("Live graph empty state", () => check('document.body.innerText.includes("No live route measurements") && !document.querySelector(".path-row,.probe-track")'));
  console.log("PASS keyboard Tab, focus indicator, Enter and empty Live view");
  await check('document.querySelector("button[aria-label=League]").click()');
  await until("successful status poll", () => check('document.querySelector(".connection-summary strong")?.textContent === "Disconnected"'));
  await check('document.querySelector(".retest").click()');
  await until("synthetic sample", () => check('!!document.querySelector(".probe-track") && document.body.innerText.includes("4/5 replies")'));
  await until("changed identity clears metrics", () => check('document.body.innerText.includes("Sample expired") && !document.querySelector(".metric-card,.probe-track")'));
  console.log("PASS synthetic probe and stale identity clearing through native IPC");
} finally {
  clearTimeout(watchdog);
  socket?.close();
  app.kill();
}
