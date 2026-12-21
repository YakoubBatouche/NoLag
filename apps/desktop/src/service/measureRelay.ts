import type { ServiceCommand, ServiceResponse, ServiceStatus } from "./serviceBridge";

export interface RelaySample {
  loopback: boolean;
  sent: number;
  received: number;
  medianRttUs: number;
  jitterP95Us: number | null;
}

function milliseconds(us: number) {
  return us < 10 ? "<0.01" : (us / 1000).toFixed(2);
}

export async function measureRelay(
  send: (command: ServiceCommand) => Promise<ServiceResponse>,
  gameId: string,
  regionId: string
) {
  const sampledAt = performance.now();
  const response = await send({ type: "probe", gameId, regionId });
  const s = response.status.relaySample;
  if (!response.ok) throw new Error(response.error?.message ?? "Relay test failed.");
  if (response.status.trafficRedirected || !response.status.probeIdentity) {
    throw new Error("No valid disconnected relay sample was returned.");
  }
  return { gameId, regionId, sampledAt, kind: "single" as const,
    identity: response.status.probeIdentity, ...formatSample(s) };
}

function formatSample(s?: RelaySample) {
  if (!s || typeof s.loopback !== "boolean" ||
      !Number.isSafeInteger(s.sent) || !Number.isSafeInteger(s.received) ||
      s.received < 1 || s.received > s.sent ||
      !Number.isSafeInteger(s.medianRttUs) || s.medianRttUs < 0 ||
      (s.jitterP95Us !== null && (!Number.isSafeInteger(s.jitterP95Us) || s.jitterP95Us < 0))) {
    throw new Error("No valid disconnected relay sample was returned.");
  }
  return {
    sent: s.sent, received: s.received,
    scope: s.loopback ? "Same PC (loopback)" : "PC to relay",
    replies: s.received + "/" + s.sent + " replies",
    rtt: milliseconds(s.medianRttUs),
    jitter: s.received > 1 && s.jitterP95Us !== null ? milliseconds(s.jitterP95Us) + " ms" : "Unavailable",
    loss: ((s.sent - s.received) * 100 / s.sent).toFixed(1) + "%"
  };
}


export async function compareLocal(
  send: (command: ServiceCommand) => Promise<ServiceResponse>,
  gameId: string,
  regionId: string
) {
  // Start the freshness clock before dispatch so slow replies never extend the window.
  const sampledAt = performance.now();
  const response = await send({ type: "compare_local", gameId, regionId });
  const { localSamples, pairIdentity, trafficRedirected } = response.status;
  if (!response.ok || trafficRedirected || !pairIdentity ||
      !Array.isArray(localSamples) || localSamples.length !== 2) {
    throw new Error(response.error?.message ?? "Two verified local relay sessions are unavailable.");
  }
  const rows = localSamples.map((sample, index) => {
    const label = index === 0 ? "Relay A" : "Relay B";
    if (sample === null) return { label, metrics: null };
    if (!sample.loopback || sample.sent !== 5) throw new Error("Unexpected local measurement window.");
    return { label, metrics: formatSample(sample) };
  });
  return { gameId, regionId, sampledAt, kind: "pair" as const, identity: pairIdentity, rows,
    scope: "PC to relay (loopback)", replies: rows.filter(r => r.metrics).length + "/2 relays responded" };
}

export type Measurement = Awaited<ReturnType<typeof measureRelay | typeof compareLocal>>;

export function freshness(result: Measurement, status: ServiceStatus | null, now = performance.now()) {
  if (!status || status.trafficRedirected) return "unavailable";
  const current = result.kind === "pair" ? status.pairIdentity : status.probeIdentity;
  if (!current || current !== result.identity || now < result.sampledAt ||
      now - result.sampledAt >= 30000) return "stale";
  return "fresh";
}
