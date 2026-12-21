import type { GameSummary, RouteMeasurement } from "../types";

export const games: GameSummary[] = [
  {
    id: "league-of-legends",
    name: "League of Legends",
    subtitle: "Riot Games · MOBA",
    accent: "#C8A86B",
    installed: true,
    running: false,
    lastRegion: "EU West",
    lastResult: "Mock result · 42 ms estimated"
  },
  {
    id: "valorant",
    name: "VALORANT",
    subtitle: "Riot Games · Tactical FPS",
    accent: "#FF6478",
    installed: true,
    running: true,
    lastRegion: "Frankfurt",
    lastResult: "Mock result · 38 ms estimated"
  },
  {
    id: "counter-strike-2",
    name: "Counter-Strike 2",
    subtitle: "Valve · Tactical FPS",
    accent: "#D9A441",
    installed: false,
    running: false,
    lastRegion: "Stockholm",
    lastResult: "No previous session"
  }
];

export const initialRoutes: RouteMeasurement[] = [
  { id: "auto", label: "Auto (recommended)", kind: "auto", pingMs: 39, jitterMs: 3.2, lossPercent: 0.1, loadPercent: null, score: 94, quality: "excellent", simulated: true, active: true },
  { id: "direct", label: "Direct (your ISP)", kind: "direct", pingMs: 87, jitterMs: 18.4, lossPercent: 2.1, loadPercent: null, score: 58, quality: "fair", simulated: true, active: false },
  { id: "marseille", label: "Marseille → EU West", kind: "relay", pingMs: 42, jitterMs: 4.1, lossPercent: 0.2, loadPercent: 34, score: 91, quality: "excellent", simulated: true, active: false },
  { id: "frankfurt", label: "Frankfurt → EU West", kind: "relay", pingMs: 39, jitterMs: 3.8, lossPercent: 0.1, loadPercent: 51, score: 92, quality: "excellent", simulated: true, active: false },
  { id: "paris", label: "Paris → EU West", kind: "relay", pingMs: 48, jitterMs: 6.9, lossPercent: 0.4, loadPercent: 27, score: 86, quality: "good", simulated: true, active: false }
];
