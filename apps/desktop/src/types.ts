export type GameId = "league-of-legends" | "valorant" | "counter-strike-2";
export type RouteMode = "smart" | "single-best" | "always-multipath" | "manual";
export type RouteKind = "auto" | "direct" | "relay" | "dual";

export interface RouteMeasurement {
  id: string;
  label: string;
  kind: RouteKind;
  pingMs: number;
  jitterMs: number;
  lossPercent: number;
  loadPercent: number | null;
  score: number;
  quality: "excellent" | "good" | "fair" | "poor";
  simulated: boolean;
  active: boolean;
}

export interface GameSummary {
  id: GameId;
  name: string;
  subtitle: string;
  accent: string;
  installed: boolean;
  running: boolean;
  lastRegion: string;
  lastResult: string;
}
