import { RoutePanel } from "./RoutePanel";
import { createSession, initialSession, sessionView } from "./service/session";
import { compareLocal, freshness, measureRelay, type Measurement } from "./service/measureRelay";
import { useEffect, useMemo, useState } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import type { CSSProperties, ReactNode } from "react";
import {
  Swords, Activity, AlertTriangle, Check, ChevronDown, CircleHelp, Gamepad2, Gauge,
  Moon, Network, Radio, Settings, ShieldCheck, Sun, Wifi, Zap, Clock3,
  ChartNoAxesCombined, UserRound, RefreshCw, Power
} from "lucide-react";
import { useNoLagStore, selectedGameDetails } from "./store/useNoLagStore";
import { discoverGames, isNativeApp, sendServiceCommand } from "./service/serviceBridge";
import type { DetectedGame } from "./service/serviceBridge";

const nav = [
  { id: "games", label: "League", icon: Gamepad2 },
  { id: "live", label: "Live", icon: Activity },
  { id: "night-report", label: "Night report", icon: ChartNoAxesCombined },
  { id: "diagnostics", label: "Diagnostics", icon: Gauge },
  { id: "settings", label: "Settings", icon: Settings },
  { id: "account", label: "Account", icon: UserRound }
] as const;

function App() {
  const {
    selectedRegion, routeMode, routes, connected, page, language, theme,
    setRegion, setRouteMode, setPage, setLanguage, toggleTheme, connect, disconnect, retest
  } = useNoLagStore();
  const selectedGame = "league-of-legends";
  const game = selectedGameDetails(selectedGame);
  const nativeApp = isNativeApp();
  const [notice, setNotice] = useState(() => nativeApp
    ? "Checking Windows service status…"
    : "Mock mode is active. All route values are simulated.");
  const [testing, setTesting] = useState(false);
  const [testFeedback, setTestFeedback] = useState<{ kind: "running" | "success" | "error"; message: string } | null>(null);
  const [coordinatorUrl, setCoordinatorUrl] = useState("");
  const [pairingCode, setPairingCode] = useState("");
  const [pairing, setPairing] = useState(false);
  const [session, setSession] = useState(initialSession);
  const [controller] = useState(() => createSession(sendServiceCommand, setSession));
  const serviceStatus = useMemo(() => session.status && ({
    ...session.status,
    observedGameDestinations: session.status.observedGameDestinations?.filter(item => item.gameId === selectedGame)
  }), [session.status]);
  const view = sessionView(session);
  const isActive = view.routed && serviceStatus?.activeGameId === selectedGame;
  const locked = nativeApp && (view.routed || view.trialBusy || !!session.pending || testing);
  const regionId = selectedRegion.toLowerCase().replace(/[^a-z0-9]+/g, "-");
  const [lastTest, setLastTest] = useState<Measurement | null>(null);
  const [expired, setExpired] = useState<Measurement | null>(null);
  useEffect(() => {
    if (!lastTest) return;
    const delay = Math.max(0, 30000 - (performance.now() - lastTest.sampledAt));
    const timer = window.setTimeout(() => setExpired(lastTest), delay);
    return () => window.clearTimeout(timer);
  }, [lastTest]);
  const selected = lastTest?.gameId === selectedGame && lastTest.regionId === regionId ? lastTest : null;
  const stale = selected && (selected === expired || freshness(selected, serviceStatus) !== "fresh");
  const sample = stale ? null : selected;
  const scope = sample ? sample.scope + " only. Game server latency is excluded." :
    view.routed ? "Relay tests pause during a session." : "Test a signed relay to measure round-trip time, jitter and loss.";
  useEffect(() => { setLastTest(null); }, [selectedGame, regionId, serviceStatus?.trafficRedirected]);
  const cards = sample?.kind === "pair" ? <div className="comparison">
    <table><caption>PC to relay / loopback only / 5 probes per endpoint</caption>
      <thead><tr><th>Relay</th><th>Median RTT</th><th>p95 jitter</th><th>Probe loss</th><th>Replies</th></tr></thead>
      <tbody>{sample.rows.map(({label, metrics}) => <tr key={label}>
        <th scope="row">{label}</th>
        {metrics ? <><td>{metrics.rtt} ms</td><td>{metrics.jitter}</td><td>{metrics.loss}</td><td>{metrics.replies}</td></>
          : <td colSpan={4}>Unavailable / no verified sample</td>}
      </tr>)}</tbody>
    </table>
  </div> : sample && <><div className="overview-grid">
    <Metric icon={<Gauge size={17}/>} label="Median RTT" value={sample.rtt + " ms"} tone="green" caption={sample.scope} />
    <Metric icon={<Activity size={17}/>} label="Jitter" value={sample.jitter} tone="blue" caption="95th percentile of RTT changes" />
    <Metric icon={<Network size={17}/>} label="Probe loss" value={sample.loss} tone="blue" caption={sample.replies} />
  </div>
  <ProbeChart sent={sample.sent} received={sample.received} />
  </>;
  const [detectedGames, setDetectedGames] = useState<DetectedGame[]>([]);
  const detected = detectedGames.find(entry => entry.gameId === selectedGame);
  const sessionConnected = nativeApp
    ? Boolean(serviceStatus?.trafficRedirected)
    : connected;

  useEffect(() => {
    if (!nativeApp) return;
    let active = true;
    let statusCheckInFlight = false;

    const refreshServiceStatus = async (announce: boolean) => {
      if (statusCheckInFlight) return;
      statusCheckInFlight = true;
      try {
        const response = await controller.request({ type: "get_status" });
        if (active && announce && response) setNotice("Windows service reached.");
      } finally {
        statusCheckInFlight = false;
      }
    };

    let discoveryCheckInFlight = false;
    const refreshDetectedGames = async (announceError: boolean) => {
      if (discoveryCheckInFlight) return;
      discoveryCheckInFlight = true;
      try {
        const games = await discoverGames();
        if (active) setDetectedGames(games);
      } catch (error) {
        if (active && announceError) {
          setNotice("Windows game discovery is unavailable: " + String(error));
        }
      } finally {
        discoveryCheckInFlight = false;
      }
    };

    void refreshServiceStatus(true);
    void refreshDetectedGames(true);
    const statusTimer = window.setInterval(() => {
      void refreshServiceStatus(false);
      void refreshDetectedGames(false);
    }, 5000);

    return () => {
      active = false;
      window.clearInterval(statusTimer);
    };
  }, [nativeApp, controller]);

  const bestRoute = useMemo(() => routes.filter((r) => r.kind === "relay").sort((a, b) => b.score - a.score)[0], [routes]);
  const diagnosticItems = useMemo(() => {
    if (!nativeApp) {
      return [
        { name: "Desktop interface", ok: true, detail: "Available in the browser preview." },
        { name: "Mock data engine", ok: true, detail: "Synthetic measurements are clearly marked." },
        { name: "Privileged service", ok: false, detail: "Only available in the installed Windows app." },
        { name: "Packet capture driver", ok: false, detail: "Not available in browser preview." },
        { name: "Relay connectivity", ok: false, detail: "No live relay session is configured." },
        { name: "License status", ok: false, detail: "Account and licensing are not implemented yet." }
      ];
    }

    const observedDestinations = serviceStatus?.observedGameDestinations ?? [];
    const activeDestinationCount = observedDestinations.filter((endpoint) => endpoint.active).length;

    return [
      { name: "Desktop interface", ok: true, detail: "The native desktop interface is running." },
      {
        name: "Windows service",
        ok: serviceStatus !== null,
        detail: serviceStatus ? `IPC reachable · service ${serviceStatus.serviceState}` : "Service status has not been received."
      },
      {
        name: "FLOW observer",
        ok: Boolean(serviceStatus?.flowObserverActive),
        detail: serviceStatus?.flowObserverMessage ?? "No observer status has been received."
      },
      {
        name: "Packet capture backend",
        ok: Boolean(serviceStatus?.captureAvailable),
        detail: serviceStatus
          ? `${serviceStatus.captureBackend} · ${serviceStatus.captureAvailable ? "available" : "unavailable"}`
          : "Service capture status has not been received."
      },
      {
        name: "Game traffic redirection",
        ok: Boolean(serviceStatus?.trafficRedirected),
        detail: !serviceStatus ? "Traffic status is unknown." : serviceStatus.trafficRedirected
          ? "The service reports that active game traffic is being redirected."
          : "No game traffic is currently being redirected."
      },
      {
        name: "Supported game process",
        ok: detectedGames.length > 0,
        detail: detectedGames.length > 0
          ? detectedGames.length + " League process(es) detected."
          : "No League process was detected in the latest scan."
      },
      {
        name: "Observed game UDP destinations",
        ok: observedDestinations.length > 0,
        detail: observedDestinations.length
          ? activeDestinationCount + " open UDP flow(s), " +
            (observedDestinations.length - activeDestinationCount) +
            " recently observed destination(s). Updated automatically by the Windows FLOW observer."
          : "No UDP destinations observed yet. The Windows FLOW observer keeps watching while the League process is running."
      },
      {
        name: "Relay session",
        ok: Boolean(serviceStatus?.activeRegionId),
        detail: serviceStatus?.activeRegionId
          ? `Session region: ${serviceStatus.activeRegionId}.`
          : "No provisioned relay session is active."
      }
    ];
  }, [nativeApp, serviceStatus, detectedGames]);

  const runRetest = async (pair = false) => {
    if (nativeApp) {
      if (!serviceStatus) {
        const message = "Relay test unavailable: waiting for the Windows service status.";
        setTestFeedback({ kind: "error", message });
        setNotice(message);
        return;
      }
      if (!serviceStatus.coordinatorPaired) {
        const message = "Pair this PC with the NoLag coordinator under Account before testing the relay.";
        setTestFeedback({ kind: "error", message });
        setNotice(message);
        setPage("account");
        return;
      }
      if (locked || view.probeBlocked) {
        const reason = view.routed ? "Disconnect the active route first."
          : view.trialBusy ? "Stop the active trial and confirm network recovery first."
          : "Another service operation is in progress. Try again when it finishes.";
        const message = "Relay test unavailable: " + reason;
        setTestFeedback({ kind: "error", message });
        setNotice(message);
        return;
      }
      setPage("games");
      setTesting(true);
      setLastTest(null);
      setTestFeedback({ kind: "running", message: "Requesting a fresh signed League session for " + selectedRegion + ". No game traffic is being redirected." });
      setNotice("Testing the League relay in " + selectedRegion + "…");
      try {
        const result = await (pair ? compareLocal : measureRelay)(sendServiceCommand, selectedGame, regionId);
        setLastTest(result);
        const message = result.kind === "single"
          ? result.scope + " relay test complete: " + result.rtt + " ms RTT, " +
            result.jitter + " ms jitter, " + result.loss + " probe loss (" + result.replies + ")."
          : result.scope + " relay comparison complete: " + result.replies + ".";
        setTestFeedback({ kind: "success", message });
        setNotice(message);
      } catch (error) {
        const detail = error instanceof Error ? error.message : String(error);
        const message = "Relay test failed: " + detail;
        setTestFeedback({ kind: "error", message });
        setNotice(message);
      } finally {
        setTesting(false);
      }
      return;
    }
    setTesting(true);
    window.setTimeout(() => {
      retest();
      setTesting(false);
      setNotice("Simulated route test completed. No real network traffic was measured.");
    }, 650);
  };
  const handleScanGames = async () => {
    if (!nativeApp) {
      setNotice("Game detection is simulated in this browser preview.");
      return;
    }
    try {
      const games = await discoverGames();
      setDetectedGames(games);
      if (games.length === 0) {
        setNotice("No League match process detected.");
      } else {
        const labels = games.map((item) => `${item.displayName} · ${item.udpEndpoints.length} local UDP endpoints`);
        setNotice(`Detected running game process: ${labels.join("; ")}. These endpoints are local-only; remote game servers are not inferred.`);
      }
    } catch (error) {
      setNotice(`Windows game discovery failed: ${String(error)}`);
    }
  };

  const handleWindowAction = async (action: "minimize" | "toggle-maximize" | "close") => {
    if (!nativeApp) return;
    try {
      const appWindow = getCurrentWindow();
      if (action === "minimize") {
        await appWindow.minimize();
      } else if (action === "toggle-maximize") {
        if (await appWindow.isMaximized()) {
          await appWindow.unmaximize();
        } else {
          await appWindow.maximize();
        }
      } else {
        await appWindow.close();
      }
    } catch (error) {
      setNotice(`Window action failed: ${String(error)}`);
    }
  };

  const handleRunDiagnostics = async () => {
    if (!nativeApp) {
      setNotice("Browser preview checks completed. Windows service, packet capture and relay checks require the installed native app.");
      return;
    }

    try {
      const games = await discoverGames();
      setDetectedGames(games);
      const response = await controller.request({ type: "get_status" });
      if (response?.ok) setNotice(games.length + " League process(es) detected.");
    } catch (error) {
      setNotice(`Diagnostics could not complete: ${String(error)}`);
    }
  };

  const handlePairDevice = async () => {
    if (!nativeApp || pairing || !coordinatorUrl.trim() || !pairingCode.trim()) return;
    setPairing(true);
    try {
      const result = await sendServiceCommand({
        type: "pair_device",
        coordinatorUrl: coordinatorUrl.trim(),
        pairingCode
      });
      setPairingCode("");
      if (result.ok) {
        setNotice("This PC is paired with the private NoLag coordinator.");
        await controller.request({ type: "get_status" });
      } else {
        setNotice(result.error?.message ?? "Device pairing failed.");
      }
    } catch (error) {
      setPairingCode("");
      setNotice("Device pairing failed: " + String(error));
    } finally {
      setPairing(false);
    }
  };

  const handleConnect = async () => {
    if (!nativeApp) {
      connect();
      return;
    }
    if (testing) return;
    const result = await controller.request({
      type: "connect",
      gameId: selectedGame,
      regionId,
      routingMode: routeMode === "single-best" ? "single_best"
        : routeMode === "always-multipath" ? "always_multipath" : routeMode
    });
    if (result?.ok && result.status.trafficRedirected) setPage("live");
    if (result) setNotice(result.error?.message ?? "Connection request completed.");
  };

  const handleCancel = async () => {
    const result = await controller.cancel();
    if (result?.ok && !result.status.trafficRedirected) setNotice("Connection cancelled. Routing is off.");
  };

  const handleDisconnect = async () => {
    if (!nativeApp) {
      disconnect();
      return;
    }
    const result = await controller.request({ type: "disconnect" });
    if (result) setNotice(result.error?.message ?? "Disconnect request completed.");
  };

  return (
    <div data-routed={view.routed} className={`app-shell ${theme}`} dir={language === "ar" ? "rtl" : "ltr"}>
      <header className="titlebar">
        <div className="brand"><span className="brand-mark"><Zap size={17} fill="currentColor" /></span><span>NoLag</span><span className="version">BETA</span></div>
        <div className="window-actions">{nativeApp ? <>
          <button type="button" className="window-control" aria-label="Minimize window" title="Minimize" onClick={() => { void handleWindowAction("minimize"); }}>−</button>
          <button type="button" className="window-control" aria-label="Maximize or restore window" title="Maximize / restore" onClick={() => { void handleWindowAction("toggle-maximize"); }}>□</button>
          <button type="button" className="window-control close" aria-label="Close window" title="Close" onClick={() => { void handleWindowAction("close"); }}>×</button>
        </> : <>
          <span className="window-dot" /><span className="window-dot" /><span className="window-dot close" />
        </>}</div>
      </header>
      <div className="workspace">
        <aside className="sidebar">
          <div className="mode-card"><div className="mode-icon"><Radio size={16} /></div><div><strong>{nativeApp ? "Windows service" : "Simulation mode"}</strong><span>{nativeApp
              ? view.label
              : "Driver not installed"}</span></div>{sessionConnected && <span className="live-dot" />}</div>
          <div className="nav-label">WORKSPACE</div>
          <nav>
            {nav.map(({ id, label, icon: Icon }) => (
              <button key={id} aria-label={label} aria-current={page === id ? "page" : undefined} title={label} className={`nav-item ${page === id ? "selected" : ""}`} onClick={() => setPage(id)}>
                <Icon size={17} strokeWidth={1.8} /><span>{label}</span>{id === "live" && sessionConnected && <i className="nav-live" />}
              </button>
            ))}
          </nav>
          <div className="sidebar-bottom">
            <div className="connection-summary"><span className="summary-icon"><Wifi size={15} /></span><div><strong>{nativeApp ? view.label : (sessionConnected ? "Session simulated" : "Not connected")}</strong><small>{nativeApp ? view.detail : (connected ? "League of Legends · Frankfurt" : "Ready for demo")}</small></div></div>
            <div className="profile-row"><div className="avatar">N</div><div><strong>{nativeApp ? "Local profile" : "Local demo"}</strong><small>{nativeApp ? "This PC" : "Mock"}</small></div><ChevronDown size={15} /></div>
          </div>
        </aside>

        <main className="main-content">
          <div className="topline">
            <div className="breadcrumbs">NoLag <span>/</span> {nav.find((n) => n.id === page)?.label}</div>
            <div className="top-actions">
              <span className="mock-pill"><span /> {nativeApp ? (serviceStatus ? "SERVICE ONLINE" : "SERVICE OFFLINE") : "MOCK DATA"}</span>
              <button className="icon-button" title="Toggle theme" onClick={toggleTheme}>{theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}</button>
              <select aria-label="Language" value={language} onChange={(e) => setLanguage(e.target.value as "en" | "fr" | "ar")}><option value="en">EN</option><option value="fr">FR</option><option value="ar">AR</option></select>
            </div>
          </div>

          {page === "games" && nativeApp && <section className="page league-home">
            <article className="league-hero">
              <div><div className="eyebrow">RIOT GAMES · MOBA</div><h1>{game.name}</h1>
                <small>{isActive ? view.detail : detected ? "Game detected" : "League only"} · {view.label}</small></div>
              <svg className="crest" viewBox="0 0 400 160" aria-hidden="true">
                <defs><linearGradient id="blade" x2=".7" y2="1"><stop stopColor="#e8faff"/><stop offset=".45" stopColor="#699bb4"/><stop offset="1" stopColor="#152439"/></linearGradient></defs>
                <circle cx="200" cy="82" r="65" stroke="#9de4ff" opacity=".35" fill="none"/>
                <circle cx="200" cy="82" r="57" stroke="#ffc078" strokeDasharray="2 6" fill="none"/>
                {[1,-1].map(k=><g key={k} transform={"translate(200 0) scale("+k+" 1)"}>
                  <path d="M0 160L0 24 36 44 50 81 140 42 84 110 148 83 96 148Z" fill="#101d2d"/>
                  <path d="M13 123L39 80 151 26 98 77 51 90 78 92 140 71 70 125Z" fill="url(#blade)"/>
                  <path d="M6 103L18 59 61 8 47 63 30 80 26 117 0 141Z" fill="url(#blade)"/>
                  <path d="M0 47L37 62 20 82 0 119Z" fill="#0b1829"/>
                  <path d="M2 85L33 70 17 86Z" fill="#ff9a39"/>
                  <path d="M36 123L158 62 74 114Z" fill="#ff8c40" opacity=".8"/>
                </g>)}
                <path d="M200 9L213 55 200 81 187 55Z" fill="#b1ebff"/><path d="M200 15L204 55 200 69Z" fill="#236083"/>
              </svg>
              <button className="subtle-button" onClick={handleScanGames}><RefreshCw size={15}/> Scan League</button>
            </article>
            <RoutePanel echo={serviceStatus?.wireguardTrial === "completed" ? serviceStatus.privateEcho : undefined} region={view.region ?? selectedRegion} routed={isActive}
                sample={sample?.kind === "single" ? sample : undefined}/>
            <div className="trial-strip" data-action={!!view.trialAction}><ShieldCheck size={16}/>
                {nativeApp && <p role="status">{view.trialDetail}</p>}
                {nativeApp && view.trialAction && <>
                  <p>{view.leagueTrial ? (serviceStatus?.wireguardTrial === "verified" && serviceStatus.tunnelBytes ?
                    "WireGuard RX / TX (bytes) " + serviceStatus.tunnelBytes.join(" / ") :
                    ("UDP " + (serviceStatus?.trialDestination ?? "destination unavailable") +
                    " - Other apps to this IP may be blocked. Match may disconnect. Auto-stop enabled.")) :
                    "One private address for all apps. The test disconnects automatically."}</p>
                  <button className="subtle-button" disabled={!!session.pending || testing || (view.routed && view.trialAction !== "stop_private_trial")}
                    onClick={() => { if (view.trialAction) void controller.request({ type: view.trialAction }); }}>
                    {view.trialButton}
                  </button>
                </>}
            </div>
            <details className="relay-details" open={!!cards || testing || !!testFeedback}>
              <summary>Signed relay diagnostics · {stale ? "Sample expired or provision changed. Test again." : sample ? "Last test" : "No relay sample"}</summary>
              <p>{scope}</p>{testFeedback && <p className={`relay-feedback ${testFeedback.kind}`} role="status">{testFeedback.message}</p>}{cards}
              <button className="subtle-button" disabled={locked || view.probeBlocked || !serviceStatus?.pairIdentity} onClick={() => runRetest(true)}>Compare local relays</button>
            </details>
          </section>}
          {page === "games" && !nativeApp && <section className="page">
            <div className="page-heading">
              <div><div className="eyebrow">LEAGUE OF LEGENDS</div>
                <h1>{view.routed ? "Active session" : "Relay setup"}</h1>
                <p>{view.routed ? view.detail : "Choose the region on your signed session and test the relay before connecting."}</p>
                {nativeApp && <p role="status">{view.trialDetail}</p>}
                {nativeApp && view.trialAction && <>
                  <p>{view.leagueTrial ? (serviceStatus?.wireguardTrial === "verified" && serviceStatus.tunnelBytes ?
                    "WireGuard RX / TX (bytes) " + serviceStatus.tunnelBytes.join(" / ") :
                    ("UDP " + (serviceStatus?.trialDestination ?? "destination unavailable") +
                    " - Other apps to this IP may be blocked. Match may disconnect. Auto-stop enabled.")) :
                    "One private address for all apps. The test disconnects automatically."}</p>
                  <button className="subtle-button" disabled={!!session.pending || testing || (view.routed && view.trialAction !== "stop_private_trial")}
                    onClick={() => { if (view.trialAction) void controller.request({ type: view.trialAction }); }}>
                    {view.trialButton}
                  </button>
                </>}
              </div>
              <button className="subtle-button" onClick={handleScanGames}><RefreshCw size={15} /> Scan League</button>
            </div>
            <article className="game-card league" data-routed={isActive} style={{ "--game-accent": game.accent } as CSSProperties}>
              <div className="game-art"><div className="art-orbit" /><div className="art-symbol" aria-hidden="true"><Swords/></div><span className="art-grid" /></div>
              <div className="game-info">
                <div className="game-title-row"><h3>{game.name}</h3>
                  {isActive ? <span className="status-tag installed"><Radio size={12}/> Routed</span> :
                    <span className="status-tag">{!nativeApp ? "Preview" : detected ? "Running" : "Not detected"}</span>}
                </div>
                <p>{game.subtitle}</p>
                <div className="game-meta">
                  <span>{isActive ? view.region : detected?.processName ?? (nativeApp ? "No League match detected" : "Simulated session")}</span>
                  <span>{isActive ? "Active session" : detected ? detected.udpEndpoints.length + " local UDP endpoints" : "League only"}</span>
                </div>
              </div>
            </article>
            <div className="section-heading"><div><h2>Route overview</h2><p>{nativeApp ? scope : `Example measurements for ${game.name}`}</p></div><span className="simulated-note">{nativeApp ? (stale ? "STALE" : sample ? "LAST TEST" : "NO SAMPLE") : "SIMULATED DATA"}</span></div>
            {nativeApp && <button className="subtle-button compare-button" disabled={locked || view.probeBlocked}
              onClick={() => runRetest(true)}>Compare local relays</button>}
            {nativeApp ? (cards ?? <div className="route-empty">
              <Network size={20} aria-hidden="true"/>
              <div><strong>{view.routed ? view.detail : testing ? "Waiting for relay replies" : stale ? "Sample expired or provision changed. Test again." : "No relay sample"}</strong>
              <p>{view.routed ? "Traffic is routed. Live network metrics are unavailable." : "The test measures this PC to the relay only. It sends no game traffic."}</p></div>
            </div>) : (<div className="overview-grid">
              <Metric icon={<Gauge size={17}/>} label="Best estimated ping" value={`${bestRoute?.pingMs ?? 0} ms`} tone="green" caption={"Relay estimate · mock"} />
              <Metric icon={<Activity size={17}/>} label="Jitter" value={`${bestRoute?.jitterMs ?? 0} ms`} tone="blue" caption={"Variation in latency"} />
              <Metric icon={<Network size={17}/>} label="Packet loss" value={`${bestRoute?.lossPercent ?? 0}%`} tone="green" caption={"Simulated packet loss"} />
            </div>)}
            <div className="callout"><ShieldCheck size={18}/><div><strong>Built to keep your other apps untouched</strong><p>{nativeApp
                ? "Connecting requires a verified driver, signed session and approved game endpoints. Other traffic stays on its normal route."
                : "NoLag is designed to redirect only the selected game’s UDP traffic. This demo does not modify your network."}</p></div></div>
          </section>}

          {(page === "live" || page === "games") && page === "live" && <section className="page">
            <div className="page-heading"><div><div className="eyebrow">SESSION MONITOR</div><h1>Live performance</h1><p>{nativeApp ? view.detail : game.name + " · " + selectedRegion + " · simulated session"}</p></div><span className={`connection-pill ${sessionConnected ? "on" : ""}`}><i />{nativeApp ? view.label : sessionConnected ? "Connected (mock)" : "Disconnected"}</span></div>
            <div className="live-hero"><div><span className="eyebrow">ESTIMATED ROUTE PING</span><div className="hero-ping">{nativeApp ? "—" : sessionConnected ? "39" : "--"}<small>ms</small></div><p>{nativeApp ? (sessionConnected ? "Live path measurements are not exposed yet." : "Connect after relay provisioning is available.") : sessionConnected ? "Simulated optimized route" : "Connect to start the mock session"}</p></div>{!nativeApp && <div className="live-comparison"><div><span>NoLag (simulated)</span><strong>39 ms</strong></div><div><span>Direct baseline</span><strong>87 ms</strong></div><div><span>Difference</span><strong className="positive">−48 ms</strong></div></div>}</div>
            <div className="section-heading"><div><h2>{nativeApp ? "Route measurements" : "Active paths"}</h2><p>{nativeApp ? "Live telemetry is not available in this service build." : "Path status is simulated, not measured."}</p></div></div>
            {nativeApp ? <div className="empty-panel"><Network size={28}/><h2>No live route measurements</h2><p>{sessionConnected ? "Relay tests are disabled during forwarding to avoid interrupting game packets." : "Use Test relay on the League page to measure the provisioned relay before connecting."}</p></div> : <div className="path-list">{routes.filter((r) => r.kind === "direct" || r.kind === "relay").map((r) => <div className="path-row" key={r.id}><span className={`path-status ${sessionConnected && r.id === "frankfurt" ? "active" : ""}`} /><strong>{r.label}</strong><span>{r.pingMs} ms</span><span>{r.lossPercent}% loss</span><span className="path-state">{sessionConnected && r.id === "frankfurt" ? "Active path" : r.kind === "direct" ? "Baseline" : "Standby"}</span></div>)}</div>}
            {!nativeApp && <div className="callout"><AlertTriangle size={18}/><div><strong>Demo data only</strong><p>These values are generated locally to preview the experience. They are not evidence of an actual latency improvement.</p></div></div>}
          </section>}

          {page === "night-report" && <section className="page"><div className="page-heading"><div><div className="eyebrow">HISTORICAL ANALYSIS</div><h1>Night report</h1><p>Understand how your connection behaves during peak hours.</p></div></div><div className="empty-panel"><Clock3 size={28}/><h2>No real sessions yet</h2><p>Once local measurement history is implemented, this page will compare Direct and NoLag by hour and day. Mock sessions are not saved as real measurements.</p></div></section>}
          {page === "diagnostics" && <section className="page">
            <div className="page-heading">
              <div><div className="eyebrow">SYSTEM HEALTH</div><h1>Diagnostics</h1><p>Review the client environment and network components.</p></div>
              <button className="primary-button" onClick={handleRunDiagnostics}><Activity size={15}/> {nativeApp ? "Refresh checks" : "Run preview check"}</button>
            </div>
            <div className="diagnostic-list">{diagnosticItems.map((item) => <div className="diagnostic-row" key={item.name}><span className={item.ok ? "diagnostic-icon ok" : "diagnostic-icon pending"}>{item.ok ? <Check size={15}/> : <CircleHelp size={15}/>}</span><div><strong>{item.name}</strong><small>{item.detail}</small></div><span className={item.ok ? "diagnostic-state ok" : "diagnostic-state"}>{item.ok ? "Ready" : "Unavailable"}</span></div>)}</div>
            {nativeApp && <div className="settings-panel">
              <div className="section-heading">
                <div><h2>Tracked game UDP destinations</h2><p>Continuously updated from Windows FLOW events. Recently closed flows stay visible for up to 10 minutes; recent history is diagnostic only and cannot authorize routing.</p></div>
                <span className="status-tag">{serviceStatus?.observedGameDestinations?.length ?? 0} tracked</span>
              </div>
              {(serviceStatus?.observedGameDestinations?.length ?? 0) > 0
                ? <div className="diagnostic-list">
                    {serviceStatus?.observedGameDestinations?.map((endpoint) => <div className="diagnostic-row" key={endpoint.gameId + ":" + endpoint.address + ":" + endpoint.port}>
                      <span className={endpoint.active ? "diagnostic-icon ok" : "diagnostic-icon pending"}><Network size={15}/></span>
                      <div><strong>{endpoint.gameId}</strong><small>{endpoint.address}:{endpoint.port} · UDP · observer updated {formatObserverAge(endpoint.lastSeenSecondsAgo)}</small></div>
                      <span className={endpoint.active ? "diagnostic-state ok" : "diagnostic-state"}>{endpoint.active ? "Socket open" : "Recently closed"}</span>
                    </div>)}
                  </div>
                : <div className="empty-panel"><Network size={24}/><h2>No game UDP destinations observed yet</h2><p>NoLag watches the League process and its UDP flow events automatically. Enter Practice Tool and generate some in-game traffic; endpoints will appear without repeatedly pressing Scan League.</p></div>}
            </div>}
          </section>}
          {page === "settings" && <section className="page"><div className="page-heading"><div><div className="eyebrow">PREFERENCES</div><h1>Settings</h1><p>Configure how NoLag behaves.</p></div></div><div className="settings-panel"><div className="setting-row"><div><strong>Language</strong><small>Choose the application language.</small></div><select value={language} onChange={(e) => setLanguage(e.target.value as "en" | "fr" | "ar")}><option value="en">English</option><option value="fr">Français</option><option value="ar">العربية</option></select></div><div className="setting-row"><div><strong>Appearance</strong><small>Switch between dark and light themes.</small></div><button className="subtle-button" onClick={toggleTheme}>{theme === "dark" ? <Sun size={15}/> : <Moon size={15}/>} {theme === "dark" ? "Light theme" : "Dark theme"}</button></div><div className="setting-row"><div><strong>Capture backend</strong><small>WinDivert availability is reported by the Windows service. A verified driver package is required before connecting.</small></div><span className="status-tag">{nativeApp ? (serviceStatus?.captureAvailable ? "Available" : "Unavailable") : "Native app only"}</span></div><div className="setting-row"><div><strong>Telemetry</strong><small>Optional anonymous aggregate diagnostics. Off by default.</small></div><span className="status-tag">Off</span></div></div></section>}
          {page === "account" && <section className="page">
            <div className="page-heading"><div><div className="eyebrow">PRIVATE TEST DEVICE</div><h1>Account</h1><p>Pair this PC with your self-hosted NoLag test server.</p></div></div>
            <div className="account-card"><div className="account-avatar"><UserRound size={24}/></div><div><h2>{serviceStatus?.coordinatorPaired ? "Device paired" : "Not paired"}</h2><p>{nativeApp ? (serviceStatus?.coordinatorPaired ? "This Windows device has a protected coordinator token. Connect can request fresh League sessions." : "Pair once with the HTTPS address and one-time code from your private test server.") : "Pairing is available in the installed Windows app."}</p></div><span className="status-tag">{nativeApp ? (serviceStatus?.coordinatorPaired ? "Paired" : "Unpaired") : "Native app required"}</span></div>
            {!serviceStatus?.coordinatorPaired && <div className="coordinator-card">
              <h2>Private coordinator</h2>
              <p>Use an HTTPS origin only. Your one-time code is sent to that server once and then cleared from this form.</p>
              <label>Coordinator HTTPS URL<input type="url" autoComplete="url" placeholder="https://your-private-test-domain" value={coordinatorUrl} onChange={(event) => setCoordinatorUrl(event.target.value)} disabled={!nativeApp || pairing}/></label>
              <label>One-time pairing code<input type="password" autoComplete="one-time-code" value={pairingCode} onChange={(event) => setPairingCode(event.target.value)} disabled={!nativeApp || pairing}/></label>
              <button className="primary-button" type="button" onClick={() => { void handlePairDevice(); }} disabled={!nativeApp || pairing || coordinatorUrl.trim().length === 0 || pairingCode.length < 32}>{pairing ? "Pairing…" : "Pair this PC"}</button>
            </div>}
          </section>}

          <footer className="page-footer"><span><span className="footer-dot" /> {nativeApp ? view.label : "Mock environment · no traffic is being redirected"}</span><span>NOLAG · 0.1.0</span></footer>
        </main>
      </div>
      <div className="toast" role="status" tabIndex={0}>{nativeApp && session.pending ? view.label : session.error?.includes("waiting for the NoLag service pipe") ? "Service offline · Install the verified service to enable network tests." : session.error ?? notice}</div>
      <div className="bottom-connect">
        <div className="connect-game"><div className="mini-game-icon">{(view.routed ? view.game : game.name).slice(0,1)}</div><div><strong>{view.routed ? view.game : game.name}</strong><small>{nativeApp ? (view.region ?? view.label) : (sessionConnected ? "Mock session running" : "Ready to optimize")}</small></div><ChevronDown size={14}/></div>
        <div className="connect-controls">
          {nativeApp ? (
            <label>
              Region
              <select disabled={locked} value={selectedRegion} onChange={(e) => setRegion(e.target.value)}>
                <option>Frankfurt</option>
                <option>Paris</option>
                <option>London</option>
                <option>Amsterdam</option>
                <option>Stockholm</option>
                <option>Madrid</option>
                <option>Istanbul</option>
              </select>
            </label>
          ) : (
            <label>
              Region
              <select disabled={locked} value={view.region ?? selectedRegion} onChange={(e) => setRegion(e.target.value)}>
                {view.routed ? (
                  <option>{view.region}</option>
                ) : (
                  <>
                    <option>Frankfurt</option>
                    <option>Paris</option>
                    <option>London</option>
                    <option>Stockholm</option>
                    <option>Madrid</option>
                    <option>Istanbul</option>
                  </>
                )}
              </select>
            </label>
          )}
          <label>
            Mode
            <select disabled={locked || nativeApp} value={routeMode} onChange={(e) => setRouteMode(e.target.value as typeof routeMode)}>
              <option value="smart">{nativeApp ? "Single destination" : "Auto / Smart"}</option>
              <option value="single-best">Single best</option>
              <option value="always-multipath" disabled>Always multipath (not available)</option>
              <option value="manual" disabled={nativeApp}>Manual{nativeApp ? " (requires multiple configured paths)" : ""}</option>
            </select>
          </label>
        </div>
        <div className="connect-actions"><button className="subtle-button retest" onClick={() => runRetest()} disabled={testing || (nativeApp && view.probeBlocked)} title={nativeApp ? (serviceStatus?.coordinatorPaired ? "Test the signed relay while disconnected" : "Click to open Account and pair this PC before testing.") : "Preview only: generates simulated measurements."}><RefreshCw size={14} className={testing ? "spin" : ""}/>{testing ? "Testing" : nativeApp ? "Test relay" : "Re-test"}</button><button disabled={nativeApp && session.pending !== "connect" && (view.blocked || (testing && !sessionConnected))} className={`connect-button ${sessionConnected ? "disconnect" : ""}`} onClick={session.pending === "connect" ? handleCancel : sessionConnected ? handleDisconnect : handleConnect}><Power size={16}/>{session.pending === "connect" ? "Cancel" : session.pending ? view.label : sessionConnected ? "Disconnect" : "Connect"}</button></div>
      </div>
    </div>
  );
}

function formatObserverAge(seconds: number): string {
  if (seconds < 5) return "just now";
  if (seconds < 60) return seconds + "s ago";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return minutes + "m ago";
  const hours = Math.floor(minutes / 60);
  return hours + "h ago";
}

function ProbeChart({ sent, received }: { sent: number; received: number }) {
  const lost = sent - received;
  return <figure className="probe-chart">
    <figcaption><strong>Probe delivery</strong><span>{received} received / {lost} lost</span></figcaption>
    <div className="probe-track" aria-hidden="true">
      <span style={{ width: (100 * received / sent) + "%" }} />
    </div>
    <div className="probe-scale" aria-hidden="true"><span>0%</span><span>50%</span><span>100%</span></div>
  </figure>;
}

function Metric({ icon, label, value, tone, caption }: { icon: ReactNode; label: string; value: string; tone: string; caption: string }) {
  return <div className="metric-card"><div className={`metric-icon ${tone}`}>{icon}</div><span>{label}</span><strong>{value}</strong><small>{caption}</small></div>;
}

export default App;
