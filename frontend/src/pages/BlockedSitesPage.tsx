import React, { useEffect, useState } from "react";
import { AlertTriangle, Plus, Trash2, Upload } from "lucide-react";
import { apiFetch } from "../api";
import { Device, DomainRule } from "../types";
import { CATEGORY_LABELS, DAY_NAMES_ID } from "../utils";

interface BlockedSitesPageProps {
  devices: Device[];
}

export const BlockedSitesPage: React.FC<BlockedSitesPageProps> = ({ devices }) => {
  const [rules, setRules] = useState<DomainRule[]>([]);
  const [categories, setCategories] = useState<Record<string, boolean>>({});
  const [domain, setDomain] = useState("");
  const [scope, setScope] = useState<"global" | "device">("global");
  const [targetMac, setTargetMac] = useState("");
  const [schedStart, setSchedStart] = useState("");
  const [schedEnd, setSchedEnd] = useState("");
  const [schedDays, setSchedDays] = useState<number[]>([0, 1, 2, 3, 4, 5, 6]);
  const [importText, setImportText] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  const loadRules = async () => {
    const res = await apiFetch<{ rules: DomainRule[]; categories: Record<string, boolean> }>(
      "/api/filter/rules"
    );
    setRules(res.rules);
    setCategories(res.categories);
  };

  useEffect(() => {
    loadRules().catch(() => {});
  }, []);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr("");
    setMsg("");
    try {
      await apiFetch("/api/filter/rules", {
        method: "POST",
        body: JSON.stringify({
          domain,
          category: "custom",
          scope,
          target_mac: scope === "device" ? targetMac : "",
          schedule_start: schedStart || null,
          schedule_end: schedEnd || null,
          schedule_days: schedDays,
        }),
      });
      setDomain("");
      setMsg("Domain berhasil ditambahkan ke daftar blokir.");
      await loadRules();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Gagal menambah domain.");
    }
  };

  const toggleCategory = async (cat: string, enabled: boolean) => {
    await apiFetch(`/api/filter/categories/${cat}`, {
      method: "POST",
      body: JSON.stringify({ enabled }),
    });
    await loadRules();
  };

  const handleImport = async () => {
    setErr("");
    setMsg("");
    try {
      const res = await apiFetch<{ added: number; skipped: number }>("/api/filter/import", {
        method: "POST",
        body: JSON.stringify({
          content: importText,
          category: "custom",
          scope: "global",
        }),
      });
      setImportText("");
      setMsg(`Impor selesai: ${res.added} domain ditambahkan, ${res.skipped} dilewati.`);
      await loadRules();
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : "Gagal impor blocklist.");
    }
  };

  const handleFileImport = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    file.text().then((txt) => setImportText(txt));
  };

  const deleteRule = async (id: number) => {
    await apiFetch(`/api/filter/rules/${id}`, { method: "DELETE" });
    await loadRules();
  };

  const toggleDay = (d: number) => {
    setSchedDays((prev) =>
      prev.includes(d) ? prev.filter((x) => x !== d) : [...prev, d].sort()
    );
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-bold">Moderasi Konten & Situs Terblokir</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Kombinasi intersepsi DNS (UDP/TCP 53), inspeksi SNI TLS (443 tanpa MITM), blokir QUIC (UDP 443), serta blokir DoT (853) & DoH publik.
        </p>
      </div>

      {/* Honest limitation banner */}
      <div className="p-3.5 rounded-xl bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-900 text-xs text-amber-800 dark:text-amber-200 flex gap-2.5">
        <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
        <div>
          <strong>Catatan Keterbatasan Teknis:</strong> Klien yang memakai{" "}
          <em>Encrypted Client Hello (ECH)</em>, VPN terenkripsi, atau proxy eksternal dapat melewati inspeksi DNS & SNI.
        </div>
      </div>

      {/* Ready-made categories */}
      <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <h3 className="font-semibold text-sm mb-3">Kategori Blokir Siap Pakai</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {Object.entries(categories).map(([cat, enabled]) => (
            <label
              key={cat}
              className="flex items-center justify-between p-3 rounded-lg border border-slate-200 dark:border-slate-800 cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800/50"
            >
              <span className="text-sm font-medium">{CATEGORY_LABELS[cat] || cat}</span>
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => toggleCategory(cat, e.target.checked)}
                className="w-4 h-4 accent-blue-600"
              />
            </label>
          ))}
        </div>
      </div>

      {/* Add Domain Form */}
      <form
        onSubmit={handleAdd}
        className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4"
      >
        <h3 className="font-semibold text-sm">Tambah Domain Terblokir</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            type="text"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="contoh: tiktok.com atau *.example.com"
            required
            className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-sm"
          />
          <select
            value={scope}
            onChange={(e) => setScope(e.target.value as "global" | "device")}
            className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-sm"
          >
            <option value="global">Berlaku Global (Semua Perangkat)</option>
            <option value="device">Khusus Satu Perangkat (MAC)</option>
          </select>
          {scope === "device" && (
            <select
              value={targetMac}
              onChange={(e) => setTargetMac(e.target.value)}
              required
              className="px-3 py-2 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-sm"
            >
              <option value="">-- Pilih Perangkat --</option>
              {devices.map((d) => (
                <option key={d.mac} value={d.mac}>
                  {d.name || d.hostname || d.mac} ({d.mac})
                </option>
              ))}
            </select>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          <span className="font-medium text-slate-500">Jadwal Aktif (opsional):</span>
          <input
            type="time"
            value={schedStart}
            onChange={(e) => setSchedStart(e.target.value)}
            className="px-2 py-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800"
          />
          <span>s/d</span>
          <input
            type="time"
            value={schedEnd}
            onChange={(e) => setSchedEnd(e.target.value)}
            className="px-2 py-1 rounded border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800"
          />
          <div className="flex gap-1">
            {DAY_NAMES_ID.map((lbl, idx) => (
              <button
                type="button"
                key={idx}
                onClick={() => toggleDay(idx)}
                className={`px-2 py-1 rounded text-[11px] ${
                  schedDays.includes(idx)
                    ? "bg-blue-600 text-white"
                    : "bg-slate-100 dark:bg-slate-800 text-slate-500"
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>
        </div>

        {err && <p className="text-xs text-rose-500">{err}</p>}
        {msg && <p className="text-xs text-emerald-500">{msg}</p>}

        <button
          type="submit"
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium"
        >
          <Plus className="w-4 h-4" /> Tambahkan Domain
        </button>
      </form>

      {/* Import Blocklist */}
      <div className="p-5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="font-semibold text-sm">Impor Blocklist dari File / Teks</h3>
          <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-xs cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-800">
            <Upload className="w-3.5 h-3.5" /> Pilih File .txt
            <input type="file" accept=".txt,.list,.hosts" onChange={handleFileImport} className="hidden" />
          </label>
        </div>
        <textarea
          rows={3}
          value={importText}
          onChange={(e) => setImportText(e.target.value)}
          placeholder="Tempel daftar domain (satu per baris, atau format hosts 0.0.0.0 domain.com)"
          className="w-full p-3 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-800 text-xs font-mono"
        />
        <button
          type="button"
          onClick={handleImport}
          disabled={!importText.trim()}
          className="px-4 py-2 rounded-lg bg-slate-800 dark:bg-slate-700 disabled:opacity-50 text-white text-xs font-medium"
        >
          Impor ke Daftar Blokir
        </button>
      </div>

      {/* Rules table */}
      <div className="overflow-x-auto rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <table className="w-full text-left text-xs">
          <thead className="bg-slate-50 dark:bg-slate-800/70 text-slate-500 uppercase text-[11px]">
            <tr>
              <th className="p-3">Domain</th>
              <th className="p-3">Kategori</th>
              <th className="p-3">Cakupan</th>
              <th className="p-3">Jadwal</th>
              <th className="p-3 text-right">Hapus</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
            {rules.map((r) => (
              <tr key={r.id}>
                <td className="p-3 font-mono font-medium">{r.domain}</td>
                <td className="p-3">{CATEGORY_LABELS[r.category] || r.category}</td>
                <td className="p-3 font-mono">
                  {r.scope === "global" ? "Global" : r.target_mac}
                </td>
                <td className="p-3">
                  {r.schedule_start && r.schedule_end
                    ? `${r.schedule_start} - ${r.schedule_end}`
                    : "Sepanjang waktu"}
                </td>
                <td className="p-3 text-right">
                  <button
                    onClick={() => deleteRule(r.id)}
                    className="p-1.5 text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/40 rounded"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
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
