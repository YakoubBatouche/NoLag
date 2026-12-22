import type { ServiceCommand, ServiceResponse, ServiceStatus } from "./serviceBridge";

type Action = Extract<ServiceCommand, { type: "connect" | "disconnect" | "start_private_trial" | "start_league_trial" | "stop_private_trial" }>;
export interface Session {
  status: ServiceStatus | null;
  pending: Action["type"] | "cancel" | "reconcile" | null;
  error: string | null;
}

export const initialSession: Session = { status: null, pending: null, error: null };

export function sessionView({ status, pending, error }: Session) {
  const trial = status?.wireguardTrial ?? "disabled";
  const trialBusy = !["disabled", "idle", "completed", "failed", "cancelled"].includes(trial);
  const leagueTrial = status?.leagueTrial === true;
  const trialAction = trial === "idle" ? (leagueTrial ? "start_league_trial" as const : "start_private_trial" as const) :
    ["preparing", "verified", "cleanup_required"].includes(trial) ? "stop_private_trial" as const : null;
  const trialButton = trial === "idle" ? (leagueTrial ? "Start Practice Tool route" : "Connect for private test") :
    trial === "cleanup_required" ? "Retry cleanup" : trial === "preparing" ? "Cancel test" : "Disconnect test";
  const trialDetail = leagueTrial ? ({
    idle: "Stockholm route ready for one Practice Tool session.",
    preparing: "Checking the League route. Traffic may already be redirected.",
    verified: "Stockholm tunnel active. Check latency in League.",
    stopping: "Stopping and checking network recovery.",
    cleanup_required: "Recovery required. Routing may still be active.",
    completed: "Test finished. Network restored. Compare the League logs.",
    cancelled: "Test cancelled. Network restored.",
    failed: "Route verification failed. Network restored.",
    disabled: "Practice Tool approval missing or expired."
  }[trial]) : trial === "cleanup_required" ? "WireGuard cleanup required. Routing may still be active." :
    trial === "stopping" ? "Stopping the private test and checking cleanup." :
    trial === "completed" ? "Private echo verified. Disconnected. League performance is unknown." :
    trial === "cancelled" ? "Private test stopped. Network restored." :
    trial === "failed" ? "Private test failed. Network restored." :
    trial === "preparing" ? "Verifying the private WireGuard destination." :
    trial === "verified" ? "Private destination verified for all apps. League routing is unverified." :
    trial === "idle" ? "WireGuard idle. Destination routes apply to all apps." :
    "WireGuard unavailable. Destination routes apply to all apps.";
  const routed = status?.trafficRedirected === true;
  const id = routed ? status?.activeGameId : null;
  const game = id === "league-of-legends" ? "League of Legends" :
    id === "valorant" ? "VALORANT" : id === "counter-strike-2" ? "Counter-Strike 2" :
    id || "Unknown game";
  const region = routed ? status?.activeRegionId || "Unknown region" : null;
  const label = pending === "cancel" ? "Cancelling" :
    pending === "reconcile" ? "Checking routing" :
    pending === "start_league_trial" ? "Starting Practice Tool route" :
    pending === "start_private_trial" ? "Starting private test" :
    pending === "stop_private_trial" || trial === "stopping" ? "Checking cleanup" :
    pending === "connect" ? "Connecting" :
    pending === "disconnect" ? "Disconnecting" :
    !status ? "Service unavailable" :
    trialBusy ? (trial === "cleanup_required" ? "Recovery required" :
      trial === "verified" ? (leagueTrial ? "Stockholm tunnel active" : "Private test active") : trial === "preparing" ? "Checking tunnel" : "Routing unknown") :
    error ? (routed ? "Error · still connected" : "Error") :
    routed ? "Connected" : "Disconnected";
  return {
    leagueTrial, routed, game, region, label, trialDetail, trialBusy, trialAction, trialButton,
    detail: trialBusy ? trialDetail : routed ? game + " · " + region : label,
    probeBlocked: pending !== null || !status || trialBusy || routed,
    blocked: pending !== null || !status || trialBusy || (!routed && status.captureAvailable === false)
  };
}

// One owner for every status write, including diagnostics and background polls.
// Increment before awaiting so a second click cannot race a React render.
export function createSession(
  send: (command: ServiceCommand) => Promise<ServiceResponse>,
  publish: (state: Session) => void
) {
  let state = initialSession;
  let revision = 0;
  let connecting: Promise<ServiceResponse> | null = null;
  function update(next: Session) {
    state = next;
    publish(next);
  }
  async function request(command: Action | { type: "get_status" }) {
    if (state.pending) return;
    const action = command.type !== "get_status";
    if (command.type === "start_league_trial" || command.type === "start_private_trial" || command.type === "stop_private_trial") {
      if (command.type !== sessionView(state).trialAction ||
          (command.type !== "stop_private_trial" && state.status?.trafficRedirected)) return;
    } else if (action && (sessionView(state).blocked || !state.status ||
        state.status.trafficRedirected !== (command.type === "disconnect"))) return;
    const ticket = ++revision;
    if (command.type !== "get_status") {
      update({ ...state, pending: command.type, error: null });
    }
    try {
      const operation = send(command);
      if (command.type === "connect") connecting = operation;
      const result = await operation;
      if (ticket !== revision) return;
      const error = result.ok ? null : result.error?.message || "Service request failed.";
      update({ status: result.status, pending: null, error });
      return result;
    } catch (cause) {
      if (ticket !== revision) return;
      if (action) return reconcile(String(cause), false);
      update({ status: null, pending: null, error: String(cause) });
    } finally {
      if (command.type === "connect") connecting = null;
    }
  }

  async function reconcile(reason: string, cancelled: boolean) {
    update({ ...state, pending: "reconcile", error: null });
    try {
      let result = await send({ type: "get_status" });
      if (!result.ok) throw new Error("Status request failed.");
      if (cancelled && result.status.trafficRedirected) {
        // A late Connect may have reached the pipe after the first Disconnect.
        await send({ type: "disconnect" });
        result = await send({ type: "get_status" });
        if (!result.ok) throw new Error("Could not confirm disconnect.");
      }
      const error = cancelled && !result.status.trafficRedirected ? null : reason;
      update({ status: result.status, pending: null, error });
      return result;
    } catch (cause) {
      update({ status: null, pending: null, error: "Routing state unknown. " + String(cause) });
    }
  }

  async function cancel() {
    if (state.pending !== "connect" || !connecting) return;
    ++revision;
    const pending = connecting;
    update({ ...state, pending: "cancel", error: null });
    // Never announce cancellation until the original attempt settles and the
    // service confirms it is no longer forwarding.
    await Promise.allSettled([pending, send({ type: "disconnect" })]);
    return reconcile("Cancellation could not be confirmed.", true);
  }
  return { request, cancel };
}
