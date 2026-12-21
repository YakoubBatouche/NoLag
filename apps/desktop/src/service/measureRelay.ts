import type { ServiceCommand, ServiceResponse } from "./serviceBridge";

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
  const response = await send({ type: "probe", gameId, regionId });
  const s = response.status.relaySample;
  if (!response.ok) throw new Error(response.error?.message ?? "Relay test failed.");
  if (!s || response.status.trafficRedirected || typeof s.loopback !== "boolean" ||
      !Number.isSafeInteger(s.sent) || !Number.isSafeInteger(s.received) ||
      s.received < 1 || s.received > s.sent ||
      !Number.isSafeInteger(s.medianRttUs) || s.medianRttUs < 0 ||
      (s.jitterP95Us !== null && (!Number.isSafeInteger(s.jitterP95Us) || s.jitterP95Us < 0))) {
    throw new Error("No valid disconnected relay sample was returned.");
  }
  return {
    gameId, regionId, sent: s.sent, received: s.received,
    scope: s.loopback ? "Same PC (loopback)" : "PC to relay",
    replies: s.received + "/" + s.sent + " replies",
    rtt: milliseconds(s.medianRttUs),
    jitter: s.received > 1 && s.jitterP95Us !== null ? milliseconds(s.jitterP95Us) + " ms" : "Unavailable",
    loss: ((s.sent - s.received) * 100 / s.sent).toFixed(1) + "%"
  };
}
