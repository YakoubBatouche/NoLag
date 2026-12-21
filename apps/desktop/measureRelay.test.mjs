// Run from the repository root with Node 24 and Python 3.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { compareLocal, freshness, measureRelay } from "./src/service/measureRelay.ts";

const game = "league-of-legends";
const region = "frankfurt";
const response = (relaySample, trafficRedirected = false) => ({
  ok: true, status: { relaySample, trafficRedirected, probeIdentity: "single" }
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

test("two separate authenticated UDP endpoints isolate timeout and reject swapped tokens", async () => {
  const data = JSON.parse(execFileSync(process.platform === "win32" ? "python" : "python3", ["-B", "-c", `
import asyncio, json, secrets
from tools.probe.probe import EchoServer, probe_endpoint, summarize
async def compare():
    keys = [secrets.token_bytes(32) for _ in range(2)]
    servers = []
    try:
        for key in keys:
            server, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: EchoServer(key), local_addr=("127.0.0.1", 0))
            servers.append(server)
        ports = [s.get_extra_info("sockname")[1] for s in servers]
        assert ports[0] != ports[1]
        async def sample(i, key):
            stats = summarize(await probe_endpoint("local", "127.0.0.1", ports[i], 5, 25, 500, key))
            if not stats["received"]:
                return None
            return dict(loopback=True, sent=stats["sent"], received=stats["received"],
                medianRttUs=round(stats["median_rtt_ms"]*1000),
                jitterP95Us=round(stats["p95_inter_sample_jitter_ms"]*1000))
        both = await asyncio.gather(sample(0, keys[0]), sample(1, keys[1]))
        partial = await asyncio.gather(sample(0, keys[0]), sample(1, keys[0]))
        print(json.dumps([both, partial]))
    finally:
        for server in servers:
            server.close()
asyncio.run(compare())
`], { encoding: "utf8", timeout: 10000 }));
  const send = localSamples => async command => {
    assert.deepEqual(command, { type: "compare_local", gameId: game, regionId: region });
    return { ok: true, status: { trafficRedirected: false, pairIdentity: "pair1", localSamples } };
  };
  const result = await compareLocal(send(data[0]), game, region);
  assert.deepEqual(result.rows.map(r => r.metrics.received), [5, 5]);
  assert.equal(result.scope, "PC to relay (loopback)");
  const partial = await compareLocal(send(data[1]), game, region);
  assert.equal(partial.rows[0].metrics.received, 5);
  assert.equal(partial.rows[1].metrics, null);
  const status = { trafficRedirected: false, pairIdentity: "pair1" };
  assert.equal(freshness(result, status, result.sampledAt + 29999), "fresh");
  assert.equal(freshness(result, status, result.sampledAt + 30000), "stale");
  assert.equal(freshness(result, { ...status, pairIdentity: "pair2" }), "stale");
  assert.equal(freshness(result, null), "unavailable");
  await assert.rejects(compareLocal(send([single, null]), game, region));
  await assert.rejects(compareLocal(send([null]), game, region));
});
