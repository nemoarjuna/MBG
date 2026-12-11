import React, { useEffect, useState } from "react";
import { Gauge, RefreshCw, Trash2 } from "lucide-react";
import { apiFetch } from "../api";
import { BandwidthPreset, Device } from "../types";
import { formatBytes, formatLimit, formatSpeed, formatTime } from "../utils";

interface DevicesPageProps {
  devices: Device[];
  onRefresh: () => void;
}

export const DevicesPage: React.FC<DevicesPageProps> = ({ devices, onRefresh }) => {
  const [presets, setPresets] = useState<BandwidthPreset[]>([]);
  const [editing, setEditing] = useState<Device | null>(null);
  const [profileId, setProfileId] = useState("normal");
  const [dlKbps, setDlKbps] = useState<string>("5120");
  const [ulKbps, setUlKbps] = useState<string>("2048");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  useEffect(() => {
    apiFetch<{ presets: BandwidthPreset[] }>("/api/presets")
      .then((res) => setPresets(res.presets))
      .catch(() => {});
  }, []);

  const openEdit = (d: Device) => {
    setEditing(d);
    setProfileId(d.profile_id || "custom");
    setDlKbps(d.dl_limit_kbps ? String(d.dl_limit_kbps) : "");
    setUlKbps(d.ul_limit_kbps ? String(d.ul_limit_kbps) : "");
    setErr("");
    setMsg("");
  };

  const handleProfileChange = (pid: string) => {
    setProfileId(pid);
    const p = presets.find((x) => x.id === pid);
    if (p) {
      setDlKbps(p.dl_limit_kbps ? String(p.dl_limit_kbps) : "");
      setUlKbps(p.ul_limit_kbps ? String(p.ul_limit_kbps) : "");
    }
  };

  const saveLimit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    setErr("");
    try {
      await apiFetch(`/api/devices/${encodeURIComponent(editing.mac)}/limit`, {
        method: "PUT",
        body: JSON.stringify({
          profile_id: profileId,
          dl_limit_kbps: dlKbps.trim() ? Number(dlKbps) : null,
          ul_limit_kbps: ulKbps.trim() ? Number(ulKbps) : null,
        }),
      });
      setMsg(`Limit bandwidth untuk ${editing.mac} diperbarui.`);
      setEditing(null);
      onRefresh();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Gagal menyimpan limit.");
    }
  };

  const handleDelete = async (mac: string) => {
    if (!confirm(`Hapus perangkat ${mac} dari daftar?`)) return;
    await apiFetch(`/api/devices/${encodeURIComponent(mac)}`, { method: "DELETE" });
    onRefresh();
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-lg font-bold">Daftar Perangkat & Batas Kecepatan</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Identitas & limit disimpan berdasarkan MAC address (tetap berlaku meski IP DHCP berubah).
          </p>
        </div>
        <button
          onClick={onRefresh}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <RefreshCw className="w-3.5 h-3.5" /> Muat Ulang
        </button>
      </div>

      {msg && (
        <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-900 text-emerald-700 dark:text-emerald-300 text-xs">
          {msg}
        </div>
      )}

      <div className="overflow-x-auto rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 dark:bg-slate-800/70 text-slate-500 dark:text-slate-400 uppercase text-[11px]">
            <tr>
              <th className="p-3.5">Perangkat</th>
              <th className="p-3.5">IP / MAC</th>
              <th className="p-3.5">Status</th>
              <th className="p-3.5">Kecepatan Live</th>
              <th className="p-3.5">Total Pakai</th>
              <th className="p-3.5">Batas (DL / UL)</th>
              <th className="p-3.5 text-right">Aksi</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {devices.map((d) => (
              <tr key={d.mac} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                <td className="p-3.5">
                  <div className="font-semibold text-sm flex items-center gap-2">
                    <span
                      className={`w-2 h-2 rounded-full ${
                        d.online ? "bg-emerald-500" : "bg-slate-400"
                      }`}
                    />
                    {d.name || d.hostname || "Perangkat Baru"}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    {d.owner ? `Pemilik: ${d.owner} • ` : ""}
                    Terlihat: {formatTime(d.last_seen)}
                  </div>
                </td>
                <td className="p-3.5 font-mono">
                  <div>{d.last_ip || "-"}</div>
                  <div className="text-[11px] text-slate-500">{d.mac}</div>
                </td>
                <td className="p-3.5">
                  <span
                    className={`px-2 py-0.5 rounded-full text-[11px] font-medium ${
                      d.status === "approved"
                        ? "bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300"
                        : d.status === "pending"
                        ? "bg-amber-100 text-amber-700 dark:bg-amber-950 dark:text-amber-300"
                        : "bg-rose-100 text-rose-700 dark:bg-rose-950 dark:text-rose-300"
                    }`}
                  >
                    {d.status === "pending" ? "belum terdaftar" : d.status}
                  </span>
                </td>
                <td className="p-3.5">
                  <div className="text-blue-600 dark:text-blue-400 font-semibold">
                    ↓ {formatSpeed(d.dl_kbps)}
                  </div>
                  <div className="text-emerald-600 dark:text-emerald-400">
                    ↑ {formatSpeed(d.ul_kbps)}
                  </div>
                </td>
                <td className="p-3.5">
                  <div>↓ {formatBytes(d.total_dl_bytes)}</div>
                  <div className="text-slate-500">↑ {formatBytes(d.total_ul_bytes)}</div>
                </td>
                <td className="p-3.5">
                  <div className="font-medium capitalize">{d.profile_id || "custom"}</div>
                  <div className="text-[11px] text-slate-500">
                    {formatLimit(d.dl_limit_kbps)} / {formatLimit(d.ul_limit_kbps)}
                  </div>
                </td>
                <td className="p-3.5 text-right space-x-2">
                  <button
                    onClick={() => openEdit(d)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-700 text-white"
                  >
                    <Gauge className="w-3.5 h-3.5" /> Atur Limit
                  </button>
                  <button
                    onClick={() => handleDelete(d.mac)}
                    className="inline-flex items-center p-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/40"
                    title="Hapus perangkat"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </td>
              </tr>
            ))}
            {devices.length === 0 && (
              <tr>
                <td colSpan={7} className="p-8 text-center text-slate-500">
                  Belum ada perangkat terdeteksi. Hubungkan perangkat ke Mobile Hotspot lalu tunggu ~2 detik.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Modal Edit Limit */}
      {editing && (
        <div className="fixed inset-0 z-50 bg-black/50 flex items-center justify-center p-4">
          <form
            onSubmit={saveLimit}
            className="w-full max-w-md bg-white dark:bg-slate-900 rounded-2xl border border-slate-200 dark:border-slate-800 p-6 space-y-4"
          >
            <h3 className="text-base font-bold">
              Atur Limit Bandwidth — {editing.name || editing.mac}
            </h3>
            <div>
              <label className="block text-xs font-medium mb-1">Profil Preset</label>
              <select
                value={profileId}
                onChange={(e) => handleProfileChange(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-sm"
              >
                {presets.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({formatLimit(p.dl_limit_kbps)} / {formatLimit(p.ul_limit_kbps)})
                  </option>
                ))}
                <option value="custom">Kustom (Manual kbps)</option>
              </select>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium mb-1">
                  Download (kbps, kosong = Unlimited)
                </label>
                <input
                  type="number"
                  min={8}
                  value={dlKbps}
                  onChange={(e) => {
                    setProfileId("custom");
                    setDlKbps(e.target.value);
                  }}
                  placeholder="Unlimited"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">
                  Upload (kbps, kosong = Unlimited)
                </label>
                <input
                  type="number"
                  min={8}
                  value={ulKbps}
                  onChange={(e) => {
                    setProfileId("custom");
                    setUlKbps(e.target.value);
                  }}
                  placeholder="Unlimited"
                  className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-sm"
                />
              </div>
            </div>
            {err && <p className="text-xs text-rose-500">{err}</p>}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setEditing(null)}
                className="px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs"
              >
                Batal
              </button>
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium"
              >
                Simpan Limit
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
