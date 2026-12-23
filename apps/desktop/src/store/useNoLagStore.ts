import { create } from "zustand";
import { games, initialRoutes } from "../mock/mockData";
import type { GameId, RouteMeasurement, RouteMode } from "../types";

interface NoLagState {
  selectedGame: GameId;
  selectedRegion: string;
  routeMode: RouteMode;
  routes: RouteMeasurement[];
  connected: boolean;
  page: "games" | "live" | "night-report" | "diagnostics" | "settings" | "account";
  language: "en" | "fr" | "ar";
  theme: "dark" | "light";
  selectGame: (id: GameId) => void;
  setRegion: (region: string) => void;
  setRouteMode: (mode: RouteMode) => void;
  setPage: (page: NoLagState["page"]) => void;
  setLanguage: (language: NoLagState["language"]) => void;
  toggleTheme: () => void;
  connect: () => void;
  disconnect: () => void;
  retest: () => void;
}

export const useNoLagStore = create<NoLagState>((set) => ({
  selectedGame: "league-of-legends",
  selectedRegion: "Frankfurt",
  routeMode: "smart",
  routes: initialRoutes,
  connected: false,
  page: "games",
  language: "en",
  theme: "dark",
  selectGame: (selectedGame) => set({ selectedGame, page: "games", connected: false }),
  setRegion: (selectedRegion) => set({ selectedRegion }),
  setRouteMode: (routeMode) => set({ routeMode }),
  setPage: (page) => set({ page }),
  setLanguage: (language) => set({ language }),
  toggleTheme: () => set((s) => ({ theme: s.theme === "dark" ? "light" : "dark" })),
  connect: () => set((s) => ({
    connected: true,
    page: "live",
    routes: s.routes.map((r) => ({ ...r, active: r.id === "auto" || r.id === "frankfurt" }))
  })),
  disconnect: () => set((s) => ({
    connected: false,
    routes: s.routes.map((r) => ({ ...r, active: r.id === "auto" }))
  })),
  retest: () => set((s) => ({
    routes: s.routes.map((r) => ({
      ...r,
      pingMs: Math.max(15, Math.round(r.pingMs + (Math.random() * 6 - 3))),
      jitterMs: Math.max(1, Number((r.jitterMs + (Math.random() * 1.2 - 0.6)).toFixed(1))),
      simulated: true
    }))
  }))
}));

export const selectedGameDetails = (id: GameId) => games.find((g) => g.id === id)!;
