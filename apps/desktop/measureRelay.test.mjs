// Run from the repository root with Node 24 and Python 3.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { measureRelay } from "./src/service/measureRelay.ts";

const game = "league-of-legends";
const region = "frankfurt";
const response = (relaySample, trafficRedirected = false) => ({
  ok: true, status: { relaySample, trafficRedirected }
});

test("desktop command displays measured local UDP only as loopback", async () => {
  // Standalone authenticated diagnostic echo supplies a fixture for the IPC boundary.
  // This does not exercise the Rust tunnel or Windows pipe.
  const raw = execFileSync(process.platform === "win32" ? "python" : "python3", ["-B", "-c", `
import asyncio, json, secrets
from tools.probe.probe import EchoServer, probe_endpoint, summarize
async def local_test():
    token = secrets.token_bytes(32)
    server, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        lambda: EchoServer(token), local_addr=("127.0.0.1", 0))
    try:
        port = server.get_extra_info("sockname")[1]
        result = await probe_endpoint("local", "127.0.0.1", port, 5, 25, 500, token)
        print(json.dumps(summarize(result)))
    finally:
        server.close()
asyncio.run(local_test())
`], { encoding: "utf8", timeout: 8000 });
  const stats = JSON.parse(raw);
  const result = await measureRelay(async command => {
    assert.deepEqual(command, { type: "probe", gameId: game, regionId: region });
    return response({
      loopback: true, sent: stats.sent, received: stats.received,
      medianRttUs: Math.round(stats.median_rtt_ms * 1000),
      jitterP95Us: Math.round(stats.p95_inter_sample_jitter_ms * 1000)
    });
  }, game, region);
  assert.equal(result.scope, "Same PC (loopback)");
  assert.equal(result.replies, "5/5 replies");
  assert.equal(result.loss, "0.0%");
  assert.match(result.rtt, /^<?[0-9]+[.][0-9]{2}$/);
  assert.match(result.jitter, / ms$/);
});

const single = { loopback: false, sent: 5, received: 1, medianRttUs: 52450, jitterP95Us: null };
test("one reply cannot measure jitter", async () => {
  const result = await measureRelay(async () => response(single), game, region);
  assert.equal(result.scope, "PC to relay");
  assert.equal(result.jitter, "Unavailable");
  assert.equal(result.rtt, "52.45");
  assert.equal(result.loss, "80.0%");
  assert.equal(result.received / result.sent, 0.2);
});

test("never substitute metrics for unavailable or inconsistent results", async () => {
  for (const value of [response(undefined), response(single, true),
      response({ ...single, received: 6 }), response({ ...single, medianRttUs: -1 }),
      { ok: false, status: {}, error: { message: "expired" } }]) {
    await assert.rejects(measureRelay(async () => value, game, region));
  }
});
