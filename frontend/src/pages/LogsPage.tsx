import React, { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { apiFetch } from "../api";
import { AuditLog, BlockedLog } from "../types";
import { formatTime } from "../utils";

export const LogsPage: React.FC = () => {
  const [tab, setTab] = useState<"blocked" | "audit">("blocked");
  const [blocked, setBlocked] = useState<BlockedLog[]>([]);
  const [audit, setAudit] = useState<AuditLog[]>([]);

  const load = async () => {
    const [bRes, aRes] = await Promise.all([
      apiFetch<{ logs: BlockedLog[] }>("/api/logs/blocked"),
      apiFetch<{ logs: AuditLog[] }>("/api/logs/audit"),
    ]);
    setBlocked(bRes.logs);
    setAudit(aRes.logs);
  };

  useEffect(() => {
    load().catch(() => {});
  }, []);

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-lg font-bold">Log Akses Terblokir & Audit Admin</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Rekaman percobaan akses domain terlarang dan seluruh aktivitas perubahan aturan oleh admin.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <div className="flex gap-1 bg-slate-200 dark:bg-slate-800 p-1 rounded-lg text-xs">
            <button
              onClick={() => setTab("blocked")}
              className={`px-3 py-1 rounded-md ${
                tab === "blocked" ? "bg-white dark:bg-slate-700 font-semibold" : "text-slate-500"
              }`}
            >
              Situs Terblokir ({blocked.length})
            </button>
            <button
              onClick={() => setTab("audit")}
              className={`px-3 py-1 rounded-md ${
                tab === "audit" ? "bg-white dark:bg-slate-700 font-semibold" : "text-slate-500"
              }`}
            >
              Audit Admin ({audit.length})
            </button>
          </div>
          <button
            onClick={() => load()}
            className="p-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {tab === "blocked" ? (
        <div className="overflow-x-auto rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-800/70 text-slate-500 uppercase text-[11px]">
              <tr>
                <th className="p-3">Waktu</th>
                <th className="p-3">Perangkat</th>
                <th className="p-3">Domain / Target</th>
                <th className="p-3">Alasan / Metode</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {blocked.map((b) => (
                <tr key={b.id}>
                  <td className="p-3 whitespace-nowrap">{formatTime(b.ts)}</td>
                  <td className="p-3 font-mono">
                    {b.device_name ? `${b.device_name} ` : ""}
                    ({b.mac || b.ip || "-"})
                  </td>
                  <td className="p-3 font-mono font-semibold text-rose-600 dark:text-rose-400">
                    {b.domain}
                  </td>
                  <td className="p-3">{b.reason}</td>
                </tr>
              ))}
              {blocked.length === 0 && (
                <tr>
                  <td colSpan={4} className="p-8 text-center text-slate-500">
                    Belum ada percobaan akses terblokir.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-800/70 text-slate-500 uppercase text-[11px]">
              <tr>
                <th className="p-3">Waktu</th>
                <th className="p-3">Admin</th>
                <th className="p-3">Aksi</th>
                <th className="p-3">Detail</th>
                <th className="p-3">IP Klien</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {audit.map((a) => (
                <tr key={a.id}>
                  <td className="p-3 whitespace-nowrap">{formatTime(a.ts)}</td>
                  <td className="p-3 font-semibold">{a.username}</td>
                  <td className="p-3 font-mono">{a.action}</td>
                  <td className="p-3">{a.details}</td>
                  <td className="p-3 font-mono">{a.client_ip}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
