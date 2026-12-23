// Discard the disposable runner's WebView profile with the VM. No debugging
// ports, screenshots, service installation or release artifacts.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp } from "node:fs/promises";
import { join, resolve } from "node:path";
import { once } from "node:events";

assert.equal(process.env.RUNNER_ENVIRONMENT, "github-hosted");
assert.equal(process.env.GITHUB_ACTIONS, "true");
assert.equal(process.platform, "win32");
const profile = await mkdtemp(join(process.env.RUNNER_TEMP, "nolag-qa-"));
const app = spawn(resolve("apps/desktop/src-tauri/target/debug/nolag-desktop.exe"), [], {
  windowsHide: true, stdio: "ignore",
  env: { ...process.env, WEBVIEW2_USER_DATA_FOLDER: profile,
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: "--force-renderer-accessibility" }
});
try {
  assert.ok(app.pid);
  const inspector = spawn("powershell.exe", [
    "-NoProfile", "-NonInteractive", "-File", "tools/package/native-accessibility.ps1",
    "-DesktopPid", String(app.pid)
  ], { windowsHide: true, stdio: "inherit", timeout: 75000 });
  const [code] = await once(inspector, "exit");
  assert.equal(code, 0, "Windows accessibility test failed");
} finally {
  app.kill();
}
