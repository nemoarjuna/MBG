import React, { useEffect, useState } from "react";
import { AlertCircle, Ban, Check, Plus, ShieldCheck, X } from "lucide-react";
import { apiFetch } from "../api";
import { BandwidthPreset, Device } from "../types";

interface MacRegistryPageProps {
  devices: Device[];
  macMode: string;
  onRefresh: () => void;
}

export const MacRegistryPage: React.FC<MacRegistryPageProps> = ({
  devices,
  macMode,
  onRefresh,
}) => {
  const [presets, setPresets] = useState<BandwidthPreset[]>([]);
  const [mac, setMac] = useState("");
  const [name, setName] = useState("");
  const [owner, setOwner] = useState("");
  const [notes, setNotes] = useState("");
  const [profileId, setProfileId] = useState("normal");
  const [status, setStatus] = useState<"approved" | "blocked">("approved");
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");

  useEffect(() => {
    apiFetch<{ presets: BandwidthPreset[] }>("/api/presets")
      .then((r) => setPresets(r.presets))
      .catch(() => {});
  }, []);

  const changeMode = async (mode: "open" | "allowlist") => {
    await apiFetch("/api/system/settings", {
      method: "PUT",
      body: JSON.stringify({ mac_mode: mode }),
    });
    onRefresh();
  };

  const setDeviceStatus = async (devMac: string, newStatus: string) => {
    await apiFetch(`/api/devices/${encodeURIComponent(devMac)}/status`, {
      method: "POST",
      body: JSON.stringify({ status: newStatus }),
    });
    onRefresh();
  };

  const handleManualSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    setMsg("");
    try {
      await apiFetch("/api/devices/manual", {
        method: "POST",
        body: JSON.stringify({
          mac,
          name,
          owner,
          notes,
          profile_id: profileId,
          status,
        }),
      });
      setMac("");
      setName("");
      setOwner("");
      setNotes("");
      setMsg("Perangkat berhasil didaftarkan/diperbarui.");
      onRefresh();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Gagal mendaftarkan MAC.");
    }
  };

  const pendingDevices = devices.filter((d) => d.status === "pending");

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-lg font-bold">Registrasi & Kontrol MAC Address</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Kelola izin akses internet perangkat berdasarkan MAC address dari tabel ARP/neighbor Windows.
          </p>
        </div>
        <div className="flex gap-1 bg-slate-200/80 dark:bg-slate-800 p-1 rounded-xl text-xs font-medium">
          <button
            onClick={() => changeMode("open")}
            className={`px-3 py-1.5 rounded-lg transition ${
              macMode === "open"
                ? "bg-white dark:bg-slate-700 shadow text-slate-900 dark:text-white"
                : "text-slate-500"
            }`}
          >
            Mode Open
          </button>
          <button
            onClick={() => changeMode("allowlist")}
            className={`px-3 py-1.5 rounded-lg transition ${
              macMode === "allowlist"
                ? "bg-blue-600 text-white shadow"
                : "text-slate-500"
            }`}
          >
            Mode Allowlist Ketat
          </button>
        </div>
      </div>

      {/* Security & Randomized MAC warning */}
      <div className="p-4 rounded-xl bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 text-xs text-amber-900 dark:text-amber-200 space-y-1.5">
        <div className="flex items-center gap-2 font-semibold">
          <AlertCircle className="w-4 h-4 shrink-0" />
          Peringatan Keamanan: MAC Spoofing & MAC Acak (Private Address)
        </div>
        <p>
          1. MAC address dapat dipalsukan oleh klien yang berniat jahat; gunakan bersama password WPA2/WPA3 hotspot yang kuat.
        </p>
        <p>
          2. Android (10+) dan iOS (14+) secara default mengaktifkan <strong>MAC Acak (Private Wi-Fi Address)</strong>, sehingga perangkat yang sama dapat muncul sebagai perangkat baru saat terhubung ulang.{" "}
          <strong>Panduan untuk pengguna hotspot ini:</strong> Buka Pengaturan Wi-Fi → tekan ikon <em>i / Roda Gigi</em> di samping nama SSID hotspot ini → ubah <strong>Privasi / Tipe Alamat MAC</strong> dari <em>Acak</em> ke <strong>MAC Perangkat / Gunakan MAC Ponsel</strong>.
        </p>
      </div>

      {/* Pending approval list */}
      <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
        <h3 className="font-semibold text-sm flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-amber-500" />
          Menunggu Persetujuan / Belum Terdaftar ({pendingDevices.length})
        </h3>
        {pendingDevices.length === 0 ? (
          <p className="text-xs text-slate-500">Tidak ada perangkat yang menunggu persetujuan.</p>
        ) : (
          <div className="space-y-2">
            {pendingDevices.map((d) => (
              <div
                key={d.mac}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-3 rounded-lg bg-slate-50 dark:bg-slate-800/60 text-xs"
              >
                <div>
                  <div className="font-semibold">{d.hostname || d.name || "Perangkat Tidak Dikenal"}</div>
                  <div className="font-mono text-slate-500">
                    MAC: {d.mac} • IP: {d.last_ip || "-"}
                  </div>
                </div>
                <div className="flex gap-2">
                  <button
                    onClick={() => setDeviceStatus(d.mac, "approved")}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white"
                  >
                    <Check className="w-3.5 h-3.5" /> Approve
                  </button>
                  <button
                    onClick={() => setDeviceStatus(d.mac, "rejected")}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white"
                  >
                    <X className="w-3.5 h-3.5" /> Reject
                  </button>
                  <button
                    onClick={() => setDeviceStatus(d.mac, "blocked")}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white"
                  >
                    <Ban className="w-3.5 h-3.5" /> Blokir
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Manual Registration Form */}
      <form
        onSubmit={handleManualSubmit}
        className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4"
      >
        <h3 className="font-semibold text-sm">Daftarkan Perangkat Manual</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-sm">
          <div>
            <label className="block text-xs font-medium mb-1">MAC Address *</label>
            <input
              type="text"
              value={mac}
              onChange={(e) => setMac(e.target.value)}
              placeholder="AA:BB:CC:DD:EE:FF"
              required
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 font-mono text-xs"
            />
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Nama Perangkat</label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Contoh: Laptop Kerja"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-xs"
            />
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Pemilik</label>
            <input
              type="text"
              value={owner}
              onChange={(e) => setOwner(e.target.value)}
              placeholder="Contoh: Budi"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-xs"
            />
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Profil Limit Bandwidth</label>
            <select
              value={profileId}
              onChange={(e) => setProfileId(e.target.value)}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-xs"
            >
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Status Awal</label>
            <select
              value={status}
              onChange={(e) => setStatus(e.target.value as "approved" | "blocked")}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-xs"
            >
              <option value="approved">Disetujui (Approved)</option>
              <option value="blocked">Diblokir (Blocked)</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Catatan</label>
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Catatan tambahan"
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-xs"
            />
          </div>
        </div>
        {err && <p className="text-xs text-rose-500">{err}</p>}
        {msg && <p className="text-xs text-emerald-500">{msg}</p>}
        <button
          type="submit"
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium"
        >
          <Plus className="w-4 h-4" /> Simpan Perangkat
        </button>
      </form>

      {/* All registered MACs quick table */}
      <div className="overflow-x-auto rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 dark:bg-slate-800/70 text-slate-500 uppercase text-[11px]">
            <tr>
              <th className="p-3">MAC</th>
              <th className="p-3">Nama / Pemilik</th>
              <th className="p-3">Catatan</th>
              <th className="p-3">Status</th>
              <th className="p-3 text-right">Ubah Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {devices.map((d) => (
              <tr key={d.mac}>
                <td className="p-3 font-mono">{d.mac}</td>
                <td className="p-3">
                  <div className="font-medium">{d.name || d.hostname || "-"}</div>
                  <div className="text-[11px] text-slate-500">{d.owner || "-"}</div>
                </td>
                <td className="p-3 text-slate-500">{d.notes || "-"}</td>
                <td className="p-3 font-semibold">{d.status}</td>
                <td className="p-3 text-right space-x-1.5">
                  <button
                    onClick={() => setDeviceStatus(d.mac, "approved")}
                    className="px-2 py-1 rounded bg-emerald-100 text-emerald-700 dark:bg-emerald-950 dark:text-emerald-300"
                  >
                    Approve
                  </button>
                  <button
                    onClick={() => setDeviceStatus(d.mac, "blocked")}
                    className="px-2 py-1 rounded bg-rose-100 text-rose-700 dark:bg-rose-950 dark:text-rose-300"
                  >
                    Blokir
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
