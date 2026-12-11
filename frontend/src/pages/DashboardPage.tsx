import React, { useEffect, useState } from "react";
import { Activity, ArrowDown, ArrowUp, Laptop, ShieldAlert, Wifi, WifiOff } from "lucide-react";
import { apiFetch } from "../api";
import { SpeedChart } from "../components/SpeedChart";
import { Device, EngineStatus, HotspotInfo, SpeedPoint, UsageDay } from "../types";
import { formatBytes, formatLimit, formatSpeed } from "../utils";

interface DashboardPageProps {
  hotspot: HotspotInfo;
  engineStatus: EngineStatus;
  engineConnected: boolean;
  devices: Device[];
  series: SpeedPoint[];
  totalDlKbps: number;
  totalUlKbps: number;
  pendingCount: number;
  onNavigate: (tab: string) => void;
}

export const DashboardPage: React.FC<DashboardPageProps> = ({
  hotspot,
  engineStatus,
  engineConnected,
  devices,
  series,
  totalDlKbps,
  totalUlKbps,
  pendingCount,
  onNavigate,
}) => {
  const [selectedMac, setSelectedMac] = useState<string>("");
  const [historyDays, setHistoryDays] = useState<number>(7);
  const [history, setHistory] = useState<UsageDay[]>([]);

  useEffect(() => {
    const qs = new URLSearchParams({ days: String(historyDays) });
    if (selectedMac) qs.set("mac", selectedMac);
    apiFetch<{ history: UsageDay[] }>(`/api/usage/history?${qs.toString()}`)
      .then((res) => setHistory(res.history))
      .catch(() => {});
  }, [historyDays, selectedMac]);

  const onlineCount = devices.filter((d) => d.online).length;
  const maxHistBytes = Math.max(
    1,
    ...history.map((h) => h.dl_bytes + h.ul_bytes)
  );

  return (
    <div className="space-y-6">
      {/* Status Banner */}
      {!engineConnected && (
        <div className="p-4 rounded-xl bg-amber-50 dark:bg-amber-950/50 border border-amber-200 dark:border-amber-800 text-amber-800 dark:text-amber-200 text-sm flex items-start gap-3">
          <ShieldAlert className="w-5 h-5 shrink-0 mt-0.5" />
          <div>
            <p className="font-semibold">Packet Engine Belum Terhubung</p>
            <p className="text-xs opacity-90 mt-0.5">
              Daftar perangkat masih terbaca melalui tabel ARP Windows, namun limit bandwidth, blokir situs, dan allowlist MAC membutuhkan service{" "}
              <code className="font-mono">engine/main.py</code> yang berjalan sebagai Administrator.
            </p>
          </div>
        </div>
      )}

      {/* Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Status Mobile Hotspot</span>
            {hotspot.active ? (
              <Wifi className="w-4 h-4 text-emerald-500" />
            ) : (
              <WifiOff className="w-4 h-4 text-slate-400" />
            )}
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-lg font-bold">
              {hotspot.active ? "Aktif" : "Nonaktif"}
            </span>
            {hotspot.active && (
              <span className="text-xs font-mono text-slate-500">
                {hotspot.subnet_cidr}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 truncate">
            {hotspot.active
              ? `${hotspot.interface_name} (${hotspot.gateway_ip})`
              : "Nyalakan Mobile Hotspot Windows"}
          </p>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Total Download / Upload</span>
            <Activity className="w-4 h-4 text-blue-500" />
          </div>
          <div className="mt-2 space-y-1">
            <div className="flex items-center gap-1.5 text-base font-bold text-blue-600 dark:text-blue-400">
              <ArrowDown className="w-4 h-4" />
              {formatSpeed(totalDlKbps)}
            </div>
            <div className="flex items-center gap-1.5 text-sm font-semibold text-emerald-600 dark:text-emerald-400">
              <ArrowUp className="w-3.5 h-3.5" />
              {formatSpeed(totalUlKbps)}
            </div>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Perangkat Tersambung</span>
            <Laptop className="w-4 h-4 text-indigo-500" />
          </div>
          <div className="mt-2 text-2xl font-bold">
            {onlineCount}{" "}
            <span className="text-sm font-normal text-slate-500">
              / {devices.length} terdaftar
            </span>
          </div>
          {pendingCount > 0 ? (
            <button
              onClick={() => onNavigate("mac")}
              className="mt-1 text-xs font-medium text-amber-600 dark:text-amber-400 hover:underline"
            >
              {pendingCount} perangkat menunggu persetujuan →
            </button>
          ) : (
            <p className="text-xs text-slate-500 mt-1">Semua MAC terpantau</p>
          )}
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Packet Engine (WinDivert)</span>
            <span
              className={`w-2.5 h-2.5 rounded-full ${
                engineConnected && engineStatus.engine_enabled
                  ? "bg-emerald-500"
                  : "bg-rose-500"
              }`}
            />
          </div>
          <div className="mt-2 text-lg font-bold">
            {!engineConnected
              ? "Offline"
              : engineStatus.engine_enabled
              ? engineStatus.windivert_active
                ? "Aktif Mengawal"
                : "Siaga"
              : "Dimatikan (Fail-Open)"}
          </div>
          <p className="text-xs text-slate-500 mt-1">
            Mode MAC: <span className="font-semibold uppercase">{engineStatus.mac_mode || "open"}</span>
          </p>
        </div>
      </div>

      {/* Live Speed Chart */}
      <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 mb-4">
          <div>
            <h2 className="font-semibold text-base">Grafik Kecepatan Real-Time</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Pembaruan otomatis setiap ~1,2 detik melalui WebSocket lokal
            </p>
          </div>
          <select
            value={selectedMac}
            onChange={(e) => setSelectedMac(e.target.value)}
            className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-xs"
          >
            <option value="">Semua Perangkat (Total)</option>
            {devices.map((d) => (
              <option key={d.mac} value={d.mac}>
                {d.name || d.hostname || d.mac} ({d.last_ip || "-"})
              </option>
            ))}
          </select>
        </div>
        <SpeedChart points={series} selectedMac={selectedMac || undefined} />
      </div>

      {/* Historical Usage & Active Devices Preview */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-semibold text-base">Riwayat Pemakaian Data</h2>
            <div className="flex gap-1 bg-slate-100 dark:bg-slate-800 p-1 rounded-lg text-xs">
              {[7, 30].map((d) => (
                <button
                  key={d}
                  onClick={() => setHistoryDays(d)}
                  className={`px-2.5 py-1 rounded-md ${
                    historyDays === d
                      ? "bg-white dark:bg-slate-700 font-semibold shadow-sm"
                      : "text-slate-500"
                  }`}
                >
                  {d} Hari
                </button>
              ))}
            </div>
          </div>
          {history.length === 0 ? (
            <p className="text-sm text-slate-500 py-8 text-center">
              Belum ada riwayat pemakaian tercatat.
            </p>
          ) : (
            <div className="space-y-3">
              {history.map((h) => {
                const total = h.dl_bytes + h.ul_bytes;
                const pct = Math.max(4, Math.round((total / maxHistBytes) * 100));
                return (
                  <div key={h.bucket_date} className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="font-mono">{h.bucket_date}</span>
                      <span>
                        DL {formatBytes(h.dl_bytes)} / UL {formatBytes(h.ul_bytes)}
                      </span>
                    </div>
                    <div className="w-full h-2 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                      <div
                        className="h-full bg-blue-500 rounded-full"
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-semibold text-base">Perangkat Aktif Saat Ini</h2>
            <button
              onClick={() => onNavigate("devices")}
              className="text-xs text-blue-600 dark:text-blue-400 hover:underline"
            >
              Kelola semua →
            </button>
          </div>
          <div className="space-y-2.5">
            {devices.slice(0, 6).map((d) => (
              <div
                key={d.mac}
                className="flex items-center justify-between p-2.5 rounded-lg bg-slate-50 dark:bg-slate-800/50 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2 font-medium truncate">
                    <span
                      className={`w-2 h-2 rounded-full shrink-0 ${
                        d.online ? "bg-emerald-500" : "bg-slate-400"
                      }`}
                    />
                    <span className="truncate">{d.name || d.hostname || "Tanpa Nama"}</span>
                  </div>
                  <div className="text-[11px] text-slate-500 font-mono mt-0.5">
                    {d.last_ip || "-"} • {d.mac}
                  </div>
                </div>
                <div className="text-right shrink-0 ml-3">
                  <div className="font-semibold text-blue-600 dark:text-blue-400">
                    ↓ {formatSpeed(d.dl_kbps)}
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Limit: {formatLimit(d.dl_limit_kbps)}
                  </div>
                </div>
              </div>
            ))}
            {devices.length === 0 && (
              <p className="text-sm text-slate-500 py-8 text-center">
                Belum ada perangkat terdeteksi pada hotspot.
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
