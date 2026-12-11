import React, { useCallback, useEffect, useState } from "react";
import {
  FileText,
  GlobeLock,
  Laptop,
  LayoutDashboard,
  LogOut,
  Menu,
  Moon,
  Settings,
  Shield,
  ShieldCheck,
  Sun,
  X,
} from "lucide-react";
import { apiFetch, getToken, openTelemetrySocket, setToken } from "./api";
import { BlockedSitesPage } from "./pages/BlockedSitesPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DevicesPage } from "./pages/DevicesPage";
import { LoginPage } from "./pages/LoginPage";
import { LogsPage } from "./pages/LogsPage";
import { MacRegistryPage } from "./pages/MacRegistryPage";
import { SettingsPage } from "./pages/SettingsPage";
import { Device, EngineStatus, HotspotInfo, SpeedPoint, TelemetryPayload } from "./types";

const NAV_ITEMS = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard },
  { id: "devices", label: "Perangkat", icon: Laptop },
  { id: "blocked", label: "Situs Terblokir", icon: GlobeLock },
  { id: "mac", label: "Registrasi MAC", icon: ShieldCheck },
  { id: "logs", label: "Log", icon: FileText },
  { id: "settings", label: "Pengaturan", icon: Settings },
];

export function App() {
  const [token, setAuthToken] = useState<string | null>(() => getToken());
  const [username, setUsername] = useState("admin");
  const [tab, setTab] = useState("dashboard");
  const [mobileMenu, setMobileMenu] = useState(false);
  const [dark, setDark] = useState<boolean>(
    () => localStorage.getItem("mbg_theme") === "dark"
  );

  const [wsConnected, setWsConnected] = useState(false);
  const [engineConnected, setEngineConnected] = useState(false);
  const [hotspot, setHotspot] = useState<HotspotInfo>({
    active: false,
    interface_name: "",
    interface_description: "",
    gateway_ip: "",
    subnet_cidr: "",
    prefix_len: 24,
    adapter_mac: "",
  });
  const [engineStatus, setEngineStatus] = useState<EngineStatus>({
    engine_running: false,
    engine_enabled: true,
    windivert_active: false,
    mac_mode: "open",
  });
  const [devices, setDevices] = useState<Device[]>([]);
  const [series, setSeries] = useState<SpeedPoint[]>([]);
  const [totalDl, setTotalDl] = useState(0);
  const [totalUl, setTotalUl] = useState(0);
  const [pendingCount, setPendingCount] = useState(0);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("mbg_theme", dark ? "dark" : "light");
  }, [dark]);

  useEffect(() => {
    const onUnauth = () => setAuthToken(null);
    window.addEventListener("mbg:unauthorized", onUnauth);
    return () => window.removeEventListener("mbg:unauthorized", onUnauth);
  }, []);

  const refreshManual = useCallback(async () => {
    if (!token) return;
    try {
      const [devRes, sysRes] = await Promise.all([
        apiFetch<{ devices: Device[] }>("/api/devices"),
        apiFetch<{
          engine_connected: boolean;
          engine: EngineStatus;
          hotspot: HotspotInfo;
          settings: Record<string, string>;
        }>("/api/system/status"),
      ]);
      setDevices(devRes.devices);
      setPendingCount(devRes.devices.filter((d) => d.status === "pending").length);
      setEngineConnected(sysRes.engine_connected);
      setEngineStatus({ ...sysRes.engine, mac_mode: sysRes.settings.mac_mode });
      if (sysRes.hotspot) setHotspot(sysRes.hotspot);
    } catch {
      // handled by apiFetch
    }
  }, [token]);

  useEffect(() => {
    if (!token) return;
    apiFetch<{ username: string }>("/api/auth/me")
      .then((u) => setUsername(u.username))
      .catch(() => {});
    refreshManual();

    const closeWs = openTelemetrySocket(
      token,
      (raw) => {
        const msg = raw as TelemetryPayload;
        if (msg?.type === "telemetry") {
          setEngineConnected(msg.engine_connected);
          setEngineStatus(msg.engine_status);
          setHotspot(msg.hotspot);
          setDevices(msg.devices);
          setPendingCount(msg.pending_count);
          setTotalDl(msg.snapshot?.total_dl_kbps ?? 0);
          setTotalUl(msg.snapshot?.total_ul_kbps ?? 0);
          if (msg.snapshot?.series) setSeries(msg.snapshot.series);
        }
      },
      setWsConnected
    );
    return closeWs;
  }, [token, refreshManual]);

  if (!token) {
    return (
      <LoginPage
        onSuccess={(user) => {
          setUsername(user);
          setAuthToken(getToken());
        }}
      />
    );
  }

  const logout = () => {
    setToken(null);
    setAuthToken(null);
  };

  return (
    <div className="min-h-screen flex flex-col lg:flex-row">
      {/* Sidebar Desktop / Mobile Drawer */}
      <aside
        className={`${
          mobileMenu ? "fixed inset-0 z-40 flex" : "hidden lg:flex"
        } lg:w-64 lg:flex-col lg:shrink-0 bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800`}
      >
        <div className="w-64 flex flex-col h-full p-4">
          <div className="flex items-center justify-between mb-6 px-2">
            <div className="flex items-center gap-2.5">
              <div className="p-2 rounded-xl bg-blue-600 text-white">
                <Shield className="w-5 h-5" />
              </div>
              <div>
                <div className="font-bold text-base leading-tight">MBG</div>
                <div className="text-[11px] text-slate-500">Hotspot Manager</div>
              </div>
            </div>
            <button
              onClick={() => setMobileMenu(false)}
              className="lg:hidden p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          <nav className="flex-1 space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = tab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    setTab(item.id);
                    setMobileMenu(false);
                  }}
                  className={`w-full flex items-center justify-between px-3 py-2.5 rounded-xl text-sm font-medium transition ${
                    active
                      ? "bg-blue-50 text-blue-700 dark:bg-blue-950/60 dark:text-blue-300"
                      : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className="w-4 h-4" />
                    {item.label}
                  </span>
                  {item.id === "mac" && pendingCount > 0 && (
                    <span className="px-1.5 py-0.5 rounded-full text-[10px] font-bold bg-amber-500 text-white">
                      {pendingCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2 text-xs">
            <div className="px-2 flex items-center justify-between text-slate-500">
              <span>Live Stream</span>
              <span className={wsConnected ? "text-emerald-500 font-medium" : "text-amber-500"}>
                {wsConnected ? "Terhubung" : "Menghubungkan..."}
              </span>
            </div>
            <div className="flex gap-2">
              <button
                onClick={() => setDark(!dark)}
                className="flex-1 flex items-center justify-center gap-1.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                {dark ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
                {dark ? "Terang" : "Gelap"}
              </button>
              <button
                onClick={logout}
                className="flex-1 flex items-center justify-center gap-1.5 py-2 rounded-lg border border-slate-200 dark:border-slate-700 text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/40"
              >
                <LogOut className="w-3.5 h-3.5" /> Keluar
              </button>
            </div>
            <div className="px-2 text-[11px] text-slate-400">Admin: {username}</div>
          </div>
        </div>
        {mobileMenu && (
          <div
            className="flex-1 bg-black/40 lg:hidden"
            onClick={() => setMobileMenu(false)}
          />
        )}
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="lg:hidden flex items-center justify-between px-4 py-3 bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 sticky top-0 z-30">
          <button
            onClick={() => setMobileMenu(true)}
            className="p-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <Menu className="w-5 h-5" />
          </button>
          <span className="font-bold text-sm">MBG Hotspot Manager</span>
          <button
            onClick={() => setDark(!dark)}
            className="p-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            {dark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto">
          {tab === "dashboard" && (
            <DashboardPage
              hotspot={hotspot}
              engineStatus={engineStatus}
              engineConnected={engineConnected}
              devices={devices}
              series={series}
              totalDlKbps={totalDl}
              totalUlKbps={totalUl}
              pendingCount={pendingCount}
              onNavigate={setTab}
            />
          )}
          {tab === "devices" && (
            <DevicesPage devices={devices} onRefresh={refreshManual} />
          )}
          {tab === "blocked" && <BlockedSitesPage devices={devices} />}
          {tab === "mac" && (
            <MacRegistryPage
              devices={devices}
              macMode={engineStatus.mac_mode || "open"}
              onRefresh={refreshManual}
            />
          )}
          {tab === "logs" && <LogsPage />}
          {tab === "settings" && <SettingsPage onRefresh={refreshManual} />}
        </main>
      </div>
    </div>
  );
}

export default App;
