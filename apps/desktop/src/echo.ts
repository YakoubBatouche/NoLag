export type Echo = { relayId: string; sampledAt: number; rttUs: number[] };

export function summarizeEcho(e: Echo | undefined, now: number) {
  if (!e || !/^[a-zA-Z0-9-]{1,64}$/.test(e.relayId) ||
      !Number.isSafeInteger(e.sampledAt) || e.sampledAt <= 0 || e.sampledAt * 1000 > now ||
      !Array.isArray(e.rttUs) || e.rttUs.length !== 10 ||
      !e.rttUs.every(v => Number.isSafeInteger(v) && v > 0 && v <= 60_000_000)) return null;
  const values = e.rttUs.map(v => v / 1000);
  const sorted = [...values].sort((a,b) => a - b);
  const changes = values.slice(1).map((v,i) => Math.abs(v - values[i]));
  return { values, median: (sorted[4] + sorted[5]) / 2, p95: sorted[9],
    jitter: Math.max(...changes), stale: now - e.sampledAt * 1000 >= 30000,
    at: new Date(e.sampledAt * 1000).toLocaleTimeString(), relay: e.relayId };
}
