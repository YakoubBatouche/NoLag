import type { RelaySample } from "./measureRelay";
import { invoke, isTauri } from "@tauri-apps/api/core";

export type RoutingMode = "smart" | "single_best" | "always_multipath" | "manual";

export type ServiceCommand =
  | { type: "ping" }
  | { type: "start_private_trial" }
  | { type: "start_league_trial" }
  | { type: "stop_private_trial" }
  | { type: "get_status" }
  | { type: "pair_device"; coordinatorUrl: string; pairingCode: string }
  | { type: "disconnect" }
  | { type: "connect"; gameId: string; regionId: string; routingMode: RoutingMode }
  | { type: "compare_local"; gameId: string; regionId: string }
  | { type: "probe"; gameId: string; regionId: string };

export interface UdpEndpoint {
  localAddress: string;
  localPort: number;
  addressFamily: string;
  ownerPid: number;
}

export interface DetectedGame {
  gameId: string;
  displayName: string;
  processName: string;
  processId: number;
  udpEndpoints: UdpEndpoint[];
}

export interface ObservedGameDestination {
  gameId: string;
  address: string;
  port: number;
  /** True while the Windows FLOW registry still has this UDP socket open. */
  active: boolean;
  /** Seconds since the latest FLOW event or observed packet for this destination. */
  lastSeenSecondsAgo: number;
}

export interface ServiceStatus {
  privateEcho?: import("../echo").Echo;
  leagueTrial?: boolean;
  trialDestination?: string;
  tunnelBytes?: [number, number];
  wireguardTrial?: "disabled" | "idle" | "preparing" | "verified" | "cleanup_required" | "stopping" | "completed" | "cancelled" | "failed";
  relaySample?: RelaySample;
  pairIdentity?: string;
  probeIdentity?: string;
  localSamples?: [RelaySample | null, RelaySample | null];
  serviceVersion: string;
  serviceState: string;
  captureBackend: string;
  captureAvailable: boolean;
  trafficRedirected: boolean;
  flowObserverActive: boolean;
  flowObserverMessage: string;
  coordinatorPaired: boolean;
  observedGameDestinations?: ObservedGameDestination[];
  activeGameId: string | null;
  activeRegionId: string | null;
  message: string;
}

export interface ServiceError {
  code: string;
  message: string;
}

export interface ServiceResponse {
  protocolVersion: number;
  requestId: string | null;
  ok: boolean;
  status: ServiceStatus;
  error: ServiceError | null;
}

export function isNativeApp(): boolean {
  return isTauri();
}

export async function sendServiceCommand(command: ServiceCommand): Promise<ServiceResponse> {
  if (!isTauri()) {
    throw new Error("The NoLag Windows service is only available inside the native desktop app.");
  }
  const requestId = typeof crypto !== "undefined" && "randomUUID" in crypto
    ? crypto.randomUUID()
    : `req-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  return invoke<ServiceResponse>("service_request", {
    request: {
      protocolVersion: 1,
      requestId,
      command
    }
  });
}

export async function discoverGames(): Promise<DetectedGame[]> {
  if (!isTauri()) {
    throw new Error("Live process discovery is only available in the native Windows app.");
  }
  const games = await invoke<DetectedGame[]>("discover_games");
  return games.filter(game => game.gameId === "league-of-legends");
}
