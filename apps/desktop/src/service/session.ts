import type { ServiceCommand, ServiceResponse, ServiceStatus } from "./serviceBridge";

type Action = Extract<ServiceCommand, { type: "connect" | "disconnect" }>;
export interface Session {
  status: ServiceStatus | null;
  pending: Action["type"] | null;
  error: string | null;
}

export const initialSession: Session = { status: null, pending: null, error: null };

export function sessionView({ status, pending, error }: Session) {
  const routed = status?.trafficRedirected === true;
  const id = routed ? status?.activeGameId : null;
  const game = id === "league-of-legends" ? "League of Legends" :
    id === "valorant" ? "VALORANT" : id === "counter-strike-2" ? "Counter-Strike 2" :
    id || "Unknown game";
  const region = routed ? status?.activeRegionId || "Unknown region" : null;
  const label = pending === "connect" ? "Connecting" :
    pending === "disconnect" ? "Disconnecting" :
    !status ? "Service unavailable" :
    error ? (routed ? "Error · still connected" : "Error") :
    routed ? "Connected" : "Disconnected";
  return {
    routed, game, region, label,
    detail: routed ? game + " · " + region : label,
    blocked: pending !== null || !status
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
  function update(next: Session) {
    state = next;
    publish(next);
  }
  async function request(command: Action | { type: "get_status" }) {
    if (state.pending) return;
    const action = command.type !== "get_status";
    if (action && (!state.status ||
        state.status.trafficRedirected !== (command.type === "disconnect"))) return;
    const ticket = ++revision;
    if (command.type !== "get_status") {
      update({ ...state, pending: command.type, error: null });
    }
    try {
      const result = await send(command);
      if (ticket !== revision) return;
      const error = result.ok ? null : result.error?.message || "Service request failed.";
      update({ status: result.status, pending: null, error });
      return result;
    } catch (cause) {
      if (ticket !== revision) return;
      update({ status: null, pending: null, error: String(cause) });
    }
  }
  return { request };
}
