import test from "node:test";
import assert from "node:assert/strict";
import { createSession, initialSession, sessionView } from "./src/service/session.ts";

const poll = { type: "get_status" };
const connect = { type: "connect", gameId: "league-of-legends", regionId: "paris", routingMode: "smart" };
const disconnect = { type: "disconnect" };
const idle = { ok: true, status: { trafficRedirected: false } };
const routed = { ok: true, status: {
  trafficRedirected: true, activeGameId: "league-of-legends", activeRegionId: "frankfurt"
} };

function harness() {
  const calls = [];
  let state = initialSession;
  const controller = createSession(command => new Promise((resolve, reject) => {
    calls.push({ command, resolve, reject });
  }), next => { state = next; });
  return { calls, cancel: controller.cancel, request: controller.request, view: () => sessionView(state) };
}

test("service identity wins over selection and stale polls cannot undo connect", async () => {
  const { request, view, calls } = harness();
  assert.equal(view().label, "Service unavailable");
  await request(connect);
  assert.equal(calls.length, 0);
  const initial = request(poll);
  calls[0].resolve(idle);
  await initial;
  assert.equal(view().label, "Disconnected");
  const stale = request(poll);
  const action = request(connect);
  assert.equal(view().label, "Connecting");
  await Promise.all([request(connect), request(disconnect), request(poll)]);
  assert.equal(calls.length, 3);
  calls[2].resolve(routed);
  await action;
  calls[1].resolve(idle);
  assert.equal(await stale, undefined);
  assert.equal(view().label, "Connected");
  assert.equal(view().game, "League of Legends");
  assert.equal(view().region, "frankfurt");
});

test("disconnect is exclusive and late transport errors are ignored", async () => {
  const { request, view, calls } = harness();
  const initial = request(poll);
  calls[0].resolve(routed);
  await initial;
  const stale = request(poll);
  const action = request(disconnect);
  assert.equal(view().label, "Disconnecting");
  await Promise.all([request(connect), request(disconnect)]);
  assert.equal(calls.length, 3);
  calls[2].resolve(idle);
  await action;
  calls[1].reject(new Error("late timeout"));
  await stale;
  assert.equal(view().label, "Disconnected");
  assert.equal(view().region, null);
});

test("newer diagnostics supersede earlier polls and failures preserve routing truth", async () => {
  const { request, view, calls } = harness();
  const first = request(poll);
  const second = request(poll);
  calls[1].resolve(routed);
  await second;
  calls[0].resolve(idle);
  await first;
  assert.equal(view().routed, true);
  const action = request(disconnect);
  calls[2].resolve({ ...routed, ok: false, error: { message: "failed" } });
  await action;
  assert.match(view().label, /^Error/);
  assert.equal(view().routed, true);
  assert.equal(view().blocked, false);
  const failed = request(poll);
  calls[3].reject(new Error("pipe closed"));
  await failed;
  assert.equal(view().label, "Service unavailable");
  assert.equal(view().blocked, true);
});

test("missing active metadata never borrows the selected game or region", () => {
  const view = sessionView({ ...initialSession, status: { trafficRedirected: true } });
  assert.equal(view.game, "Unknown game");
  assert.equal(view.region, "Unknown region");
});

const tick = () => new Promise(resolve => setImmediate(resolve));

test("cancel waits for delayed flow and reconciles a late successful connect", async () => {
  const { request, cancel, view, calls } = harness();
  const initial = request(poll);
  calls[0].resolve(idle);
  await initial;
  const attempt = request(connect);
  const stopping = cancel();
  await cancel();
  assert.equal(view().label, "Cancelling");
  assert.deepEqual(calls[2].command, disconnect);
  calls[2].resolve(idle);
  await tick();
  assert.equal(view().label, "Cancelling");
  calls[1].resolve(routed);
  assert.equal(await attempt, undefined);
  await tick();
  assert.deepEqual(calls[3].command, poll);
  calls[3].resolve(routed);
  await tick();
  assert.deepEqual(calls[4].command, disconnect);
  calls[4].resolve(idle);
  await tick();
  calls[5].resolve(idle);
  await stopping;
  assert.equal(view().label, "Disconnected");
});

test("pipe timeout never claims a disconnect before reconciling", async () => {
  const { request, view, calls } = harness();
  const initial = request(poll);
  calls[0].resolve(idle);
  await initial;
  const attempt = request(connect);
  calls[1].reject(new Error("pipe timeout"));
  await tick();
  assert.equal(view().label, "Checking routing");
  assert.deepEqual(calls[2].command, poll);
  calls[2].resolve(routed);
  await attempt;
  assert.equal(view().routed, true);
  assert.equal(view().blocked, false);
});

test("private destination cannot be presented or controlled as League routing", async () => {
  for (const wireguardTrial of ["preparing", "verified", "cleanup_required", "disabled"]) {
    const { request, calls, view } = harness();
    const ready = request(poll);
    calls[0].resolve({ ok: true, status: { trafficRedirected: false, captureAvailable: false, wireguardTrial } });
    await ready;
    assert.equal(view().routed, false);
    assert.equal(view().blocked, true);
    assert.equal(view().probeBlocked, wireguardTrial !== "disabled");
    assert.notEqual(view().label, "Connected");
    await request(connect);
    assert.equal(calls.length, 1);
    if (wireguardTrial === "cleanup_required") assert.equal(view().label, "Recovery required");
  }
});

test("owner trial controls cannot send endpoints or confuse echo with gameplay", async () => {
  const { request, calls, view } = harness();
  const answer = (i, wireguardTrial) => calls[i].resolve({ ok: true, status: {
    trafficRedirected: false, captureAvailable: false, wireguardTrial
  } });
  const read = request(poll);
  answer(0, "idle"); await read;
  assert.equal(view().trialAction, "start_private_trial");
  const start = request({ type: view().trialAction });
  await request({ type: "start_private_trial" });
  assert.deepEqual(calls[1].command, { type: "start_private_trial" });
  answer(1, "preparing"); await start;
  assert.equal(view().trialAction, "stop_private_trial");
  const stop = request({ type: view().trialAction });
  answer(2, "stopping"); await stop;
  assert.equal(view().trialAction, null);
  for (const state of ["completed", "failed", "cancelled"]) {
    const refresh = request(poll);
    answer(calls.length - 1, state); await refresh;
    assert.equal(view().routed, false);
    assert.equal(view().trialAction, null);
    assert.equal(view().trialBusy, false);
  }
});

test("Practice Tool and private echo never share a start action or result label", () => {
  const view = trial => sessionView({ ...initialSession, status: {
    trafficRedirected: false, leagueTrial: true, wireguardTrial: trial
  } });
  assert.equal(view("idle").trialAction, "start_league_trial");
  assert.equal(view("preparing").trialAction, "stop_private_trial");
  assert.equal(view("verified").label, "Stockholm tunnel active");
  assert.match(view("completed").trialDetail, /League logs/);
  assert.equal(view("disabled").trialAction, null);
});
