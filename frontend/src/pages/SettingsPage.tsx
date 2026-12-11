import React, { useEffect, useState } from "react";
import { Power, RotateCcw, Save } from "lucide-react";
import { apiFetch } from "../api";
import { BandwidthPreset } from "../types";

interface SettingsPageProps {
  onRefresh: () => void;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({ onRefresh }) => {
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [presets, setPresets] = useState<BandwidthPreset[]>([]);
  const [engineEnabled, setEngineEnabled] = useState(true);
  const [curPass, setCurPass] = useState("");
  const [newPass, setNewPass] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  const load = async () => {
    const [sysRes, presRes] = await Promise.all([
      apiFetch<{ settings: Record<string, string>; engine: { engine_enabled: boolean } }>(
        "/api/system/status"
      ),
      apiFetch<{ presets: BandwidthPreset[] }>("/api/presets"),
    ]);
    setSettings(sysRes.settings);
    setEngineEnabled(sysRes.settings.engine_enabled !== "false");
    setPresets(presRes.presets);
  };

  useEffect(() => {
    load().catch(() => {});
  }, []);

  const saveNetworkSettings = async () => {
    setErr("");
    setMsg("");
    try {
      await apiFetch("/api/system/settings", {
        method: "PUT",
        body: JSON.stringify({
          limiter_mode: settings.limiter_mode || "delay",
          block_quic: settings.block_quic === "true",
          block_dot_doh: settings.block_dot_doh === "true",
          dns_block_action: settings.dns_block_action || "nxdomain",
        }),
      });
      await apiFetch("/api/settings/default-limit", {
        method: "PUT",
        body: JSON.stringify({
          profile_id: settings.default_profile_id || "normal",
        }),
      });
      setMsg("Pengaturan berhasil disimpan & disinkronkan ke Packet Engine.");
      onRefresh();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Gagal menyimpan pengaturan.");
    }
  };

  const toggleKillSwitch = async () => {
    const next = !engineEnabled;
    await apiFetch("/api/system/kill-switch", {
      method: "POST",
      body: JSON.stringify({ enabled: next }),
    });
    setEngineEnabled(next);
    setMsg(
      next
        ? "Packet Engine diaktifkan kembali."
        : "Kill switch aktif: Packet Engine dimatikan (fail-open, seluruh trafik lewat normal)."
    );
    onRefresh();
  };

  const handleResetAll = async () => {
    if (!confirm("Reset semua batas kecepatan, blokir situs, dan ubah mode MAC ke Open?")) {
      return;
    }
    await apiFetch("/api/system/reset-rules", { method: "POST" });
    setMsg("Semua aturan berhasil direset ke bawaan aman.");
    await load();
    onRefresh();
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    setMsg("");
    try {
      await apiFetch("/api/auth/change-password", {
        method: "POST",
        body: JSON.stringify({ current_password: curPass, new_password: newPass }),
      });
      setCurPass("");
      setNewPass("");
      setMsg("Password admin berhasil diperbarui.");
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Gagal mengganti password.");
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h2 className="text-lg font-bold">Pengaturan Sistem & Keamanan</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Atur perilaku token bucket, moderasi protokol terenkripsi, kill switch darurat, dan password admin.
        </p>
      </div>

      {msg && (
        <div className="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-900 text-emerald-700 dark:text-emerald-300 text-xs">
          {msg}
        </div>
      )}
      {err && (
        <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/50 border border-rose-200 dark:border-rose-900 text-rose-700 dark:text-rose-300 text-xs">
          {err}
        </div>
      )}

      {/* Emergency Controls */}
      <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
        <h3 className="font-semibold text-sm">Kontrol Darurat (Fail-Safe)</h3>
        <div className="flex flex-wrap gap-3">
          <button
            onClick={toggleKillSwitch}
            className={`inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-xs font-semibold text-white ${
              engineEnabled
                ? "bg-rose-600 hover:bg-rose-700"
                : "bg-emerald-600 hover:bg-emerald-700"
            }`}
          >
            <Power className="w-4 h-4" />
            {engineEnabled ? "Matikan Engine (Kill Switch)" : "Aktifkan Kembali Engine"}
          </button>
          <button
            onClick={handleResetAll}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-amber-400 text-amber-700 dark:text-amber-300 hover:bg-amber-50 dark:hover:bg-amber-950/40 text-xs font-semibold"
          >
            <RotateCcw className="w-4 h-4" /> Reset Semua Aturan
          </button>
        </div>
      </div>

      {/* Packet Engine Policy Settings */}
      <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
        <h3 className="font-semibold text-sm">Kebijakan Packet Engine & Default Perangkat Baru</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="block font-medium mb-1">Profil Limit Default Perangkat Baru</label>
            <select
              value={settings.default_profile_id || "normal"}
              onChange={(e) =>
                setSettings({ ...settings, default_profile_id: e.target.value })
              }
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800"
            >
              {presets.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label className="block font-medium mb-1">Strategi Token Bucket</label>
            <select
              value={settings.limiter_mode || "delay"}
              onChange={(e) => setSettings({ ...settings, limiter_mode: e.target.value })}
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800"
            >
              <option value="delay">Delay Antrean Terbatas + Tail-Drop (Direkomendasikan)</option>
              <option value="drop">Drop Langsung (Strict Policing)</option>
            </select>
          </div>

          <div>
            <label className="block font-medium mb-1">Aksi Respons DNS Terblokir</label>
            <select
              value={settings.dns_block_action || "nxdomain"}
              onChange={(e) =>
                setSettings({ ...settings, dns_block_action: e.target.value })
              }
              className="w-full px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800"
            >
              <option value="nxdomain">Kirim NXDOMAIN</option>
              <option value="zero_ip">Kirim IP 0.0.0.0</option>
              <option value="drop">Drop Paket DNS</option>
            </select>
          </div>

          <div className="space-y-2 pt-2">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={settings.block_quic === "true"}
                onChange={(e) =>
                  setSettings({ ...settings, block_quic: e.target.checked ? "true" : "false" })
                }
                className="w-4 h-4 accent-blue-600"
              />
              <span>Blokir QUIC (UDP 443) agar browser fallback ke TCP/TLS SNI</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={settings.block_dot_doh === "true"}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    block_dot_doh: e.target.checked ? "true" : "false",
                  })
                }
                className="w-4 h-4 accent-blue-600"
              />
              <span>Blokir DNS-over-TLS (853) & Endpoint DoH Publik</span>
            </label>
          </div>
        </div>

        <button
          onClick={saveNetworkSettings}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium"
        >
          <Save className="w-4 h-4" /> Simpan Pengaturan
        </button>
      </div>

      {/* Password change */}
      <form
        onSubmit={handleChangePassword}
        className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4"
      >
        <h3 className="font-semibold text-sm">Ubah Password Admin</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <input
            type="password"
            value={curPass}
            onChange={(e) => setCurPass(e.target.value)}
            placeholder="Password saat ini"
            required
            className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800"
          />
          <input
            type="password"
            value={newPass}
            onChange={(e) => setNewPass(e.target.value)}
            placeholder="Password baru (min. 6 karakter)"
            required
            className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800"
          />
        </div>
        <button
          type="submit"
          className="px-4 py-2 rounded-lg bg-slate-800 dark:bg-slate-700 text-white text-xs font-medium"
        >
          Perbarui Password
        </button>
      </form>
    </div>
  );
};
