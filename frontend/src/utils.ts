export function formatSpeed(kbps?: number | null): string {
  const v = kbps ?? 0;
  if (v >= 1000) return `${(v / 1000).toFixed(2)} Mbps`;
  return `${v.toFixed(1)} kbps`;
}

export function formatLimit(kbps: number | null): string {
  if (kbps === null || kbps <= 0) return "Unlimited";
  if (kbps >= 1000) return `${(kbps / 1000).toFixed(1)} Mbps`;
  return `${kbps} kbps`;
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(idx === 0 ? 0 : 2)} ${units[idx]}`;
}

export function formatTime(ts?: number): string {
  if (!ts) return "-";
  return new Date(ts * 1000).toLocaleString("id-ID", {
    day: "2-digit",
    month: "short",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export const DAY_NAMES_ID = ["Sen", "Sel", "Rab", "Kam", "Jum", "Sab", "Min"];

export const CATEGORY_LABELS: Record<string, string> = {
  media_sosial: "Media Sosial",
  streaming: "Streaming Video",
  judi: "Judi Online",
  dewasa: "Konten Dewasa",
  custom: "Kustom",
  doh: "DNS-over-HTTPS",
};
