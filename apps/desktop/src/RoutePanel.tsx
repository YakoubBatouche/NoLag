import { useEffect, useState } from "react";
import { Activity, Gauge, Network } from "lucide-react";
import { summarizeEcho, type Echo } from "./echo";

import type { Measurement } from "./service/measureRelay";

export function RoutePanel({ echo, routed, region, sample }: {
  echo?: Echo; routed: boolean; region: string;
  sample?: Extract<Measurement, {kind: "single"}>;
}) {
  const [time, setTime] = useState(Date.now);
  useEffect(() => {
    setTime(Date.now());
    if (!echo) return;
    const id = window.setInterval(() => setTime(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, [echo?.sampledAt]);
  const data = summarizeEcho(sample || routed ? undefined : echo, time);
  const values = data?.values ?? [];
  const lo = Math.max(0, Math.floor(Math.min(...values)) - 1);
  const hi = Math.ceil(Math.max(...values)) + 1;
  const points = values.map((v,i) => [i*100, 52 - (v-lo)*48/(hi-lo)]);
  const line = points.map(p=>p.join(",")).join(" ");
  const relay = data?.relay ?? region;
  const relayLabel = relay.split("-").map(part => part ? part[0].toUpperCase() + part.slice(1) : part).join(" ");
  const local = sample?.scope === "Same PC (loopback)";
  const relayCoordinates: Record<string, [number, number]> = {
    frankfurt: [425, 54],
    paris: [411, 57],
    london: [398, 48],
    amsterdam: [418, 50],
    stockholm: [438, 39],
    madrid: [404, 74],
    istanbul: [457, 71]
  };
  const relayPosition = local ? null : relayCoordinates[relay.toLowerCase()] ?? null;
  return <div className="telemetry">
    <div className="atlas" data-active={routed}>
      <svg viewBox="0 0 840 154" aria-hidden="true" preserveAspectRatio="xMidYMid meet">
        <defs>
          <pattern id="sea" width="24" height="24" patternUnits="userSpaceOnUse"><path d="M24 0H0V24" fill="none" stroke="currentColor" opacity=".16"/></pattern>
          <linearGradient id="land"><stop stopColor="#293644"/><stop offset=".5" stopColor="#47556a"/><stop offset="1" stopColor="#253340"/></linearGradient>
        </defs>
        <rect width="840" height="154" fill="url(#sea)"/>
        <g fill="url(#land)" stroke="#788ca2" strokeWidth=".5" opacity=".63" transform="translate(374 294) scale(3.55 -4.3)">
          <path d="M-166 71L-131 69 -101 73 -82 70 -65 59 -56 52 -68 48 -63 44 -73 41 -80 32 -81 26 -89 30 -97 27 -101 20 -110 24 -122 40 -124 49 -141 59Z M-51 60L-44 60 -23 70 -48 81 -66 74Z M-24 64L-19 66 -13 65 -17 63Z"/>
          <path d="M-17 14L-10 29 -6 36 0 36 10 37 11 33 21 32 27 31 33 31 39 20 48 10 48 -1 -8 -2Z M-9 37L-9 43 -1 43 -1 46 -5 48 1 50 4 52 8 54 9 57 11 57 10 54 14 54 20 55 24 58 28 60 23 60 25 65 21 63 18 59 15 56 12 56 11 59 6 58 5 62 13 66 21 70 32 70 42 66 63 69 80 72 110 72 148 62 153 52 133 43 124 38 121 29 105 21 85 22 68 25 56 27 49 30 40 36 30 36 26 40 23 40 24 37 19 40 14 45 12 45 16 41 18 40 16 38 12 42 8 44 4 43 2 41 -1 38 -5 36Z M-6 50L-3 52 -5 55 -6 58 -3 58 0 54 1 51Z M-10 52L-9 55 -6 55 -7 52Z"/>
          <path d="M28 41L32 44 38 45 40 43 37 41Z" fill="#131c29"/>
        </g>
        {relayPosition && <g fill="none" stroke="#ff833d">
          <path className="arc" d={"M385 136Q" + (relayPosition[0] - 58) + " 62 " + relayPosition[0] + " " + relayPosition[1]} strokeWidth="2" strokeDasharray="5 4"/>
          <circle cx="385" cy="136" r="8" opacity=".4"/><circle cx="385" cy="136" r="3" fill="#ff883c"/>
          <circle cx={relayPosition[0]} cy={relayPosition[1]} r="8" opacity=".4"/><circle cx={relayPosition[0]} cy={relayPosition[1]} r="3" fill="#ff883c"/>
          <g stroke="none" fill="#fff" fontSize="11" fontWeight="700"><text x="368" y="135" textAnchor="end">ALGERIA</text><text x={relayPosition[0] + 14} y={relayPosition[1] + 3}>{relayLabel.toUpperCase()}</text></g>
        </g>}
      </svg>
      <div className="atlas-caption"><b>{data ? "LAST PRIVATE TEST" : sample ? "SIGNED RELAY TEST" : routed ? "ACTIVE ROUTE" : "ROUTE PREVIEW"}</b><span>{local ? "Loopback" : "Algeria → " + relayLabel}</span><small>Relay only · schematic</small></div>
      <span className="atlas-state">{sample ? "MEASURED" : data ? (data.stale ? "STALE" : "MEASURED") : "NO SAMPLE"}</span>
    </div>
    <div className="gauges">
      <div><span><Gauge size={14}/>Latency (RTT)</span><b>{sample?.rtt ?? data?.median.toFixed(2) ?? "—"} <small>ms</small></b><em>{data ? "Median · P95 " + data.p95.toFixed(2) + " ms" : sample?.scope ?? "Median · PC to relay"}</em></div>
      <div><span><Activity size={14}/>Jitter</span><b>{sample ? sample.jitter.replace(" ms", "").replace("Unavailable", "—") : data?.jitter.toFixed(2) ?? "—"} <small>ms</small></b><em>P95 of RTT changes</em></div>
      <div><span><Network size={14}/>Relay probe loss</span><b>{sample ? sample.loss.replace("%","") : data ? "0.00" : "—"} <small>%</small></b><em>{sample ? sample.scope + " · not League game-server loss" : data ? "10 of 10 relay replies · not League loss" : "No verified relay replies yet"}</em></div>
    </div>
    <div className="trace"><header>Round-trip time <span>{data ? data.at + " · 10 samples · ms" : sample ? "Summary only" : "Waiting for a verified test"}</span></header>
      <div className="plot">{data ? <svg viewBox="0 0 900 56" preserveAspectRatio="none" role="img" aria-label={"RTT milliseconds " + values.join(", ")}>
        <defs><linearGradient id="area" x2="0" y2="1"><stop stopColor="#ff7826" stopOpacity=".35"/><stop offset="1" stopColor="#ff7826" stopOpacity="0"/></linearGradient></defs>
        <polygon points={"0,56 "+line+" 900,56"} fill="url(#area)"/>
        <polyline points={line} fill="none" stroke="#ff873f" strokeWidth="2" vectorEffect="non-scaling-stroke"/>
        {points.map(([x,y],i)=><circle key={x} cx={x} cy={y} r="3" fill="#ff934e"><title>{values[i].toFixed(2)} ms</title></circle>)}
      </svg> : <span>{sample ? "Individual timings unavailable" : "No latency data"}</span>}</div>
    </div>
  </div>;
}
