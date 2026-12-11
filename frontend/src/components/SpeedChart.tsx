import React from "react";
import { SpeedPoint } from "../types";
import { formatSpeed } from "../utils";

interface SpeedChartProps {
  points: SpeedPoint[];
  selectedMac?: string;
  height?: number;
}

export const SpeedChart: React.FC<SpeedChartProps> = ({
  points,
  selectedMac,
  height = 180,
}) => {
  const width = 640;
  const pad = 24;

  const series = points.slice(-45).map((p) => {
    if (selectedMac && p.devices && p.devices[selectedMac]) {
      return {
        dl: p.devices[selectedMac].dl_kbps,
        ul: p.devices[selectedMac].ul_kbps,
      };
    }
    return {
      dl: selectedMac ? 0 : p.total_dl_kbps,
      ul: selectedMac ? 0 : p.total_ul_kbps,
    };
  });

  const maxVal = Math.max(
    500,
    ...series.map((s) => Math.max(s.dl, s.ul))
  );

  const makePath = (key: "dl" | "ul") => {
    if (series.length < 2) return "";
    const stepX = (width - pad * 2) / Math.max(1, series.length - 1);
    return series
      .map((s, i) => {
        const x = pad + i * stepX;
        const y = height - pad - (s[key] / maxVal) * (height - pad * 2);
        return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");
  };

  const dlPath = makePath("dl");
  const ulPath = makePath("ul");

  return (
    <div className="w-full">
      <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 mb-2">
        <div className="flex items-center gap-4">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-1.5 rounded bg-blue-500 inline-block" />
            Download ({formatSpeed(series[series.length - 1]?.dl ?? 0)})
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-1.5 rounded bg-emerald-500 inline-block" />
            Upload ({formatSpeed(series[series.length - 1]?.ul ?? 0)})
          </span>
        </div>
        <span>Skala maks: {formatSpeed(maxVal)}</span>
      </div>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-44 bg-slate-100/70 dark:bg-slate-900/60 rounded-lg border border-slate-200 dark:border-slate-800"
        preserveAspectRatio="none"
      >
        {[0.25, 0.5, 0.75].map((ratio) => {
          const y = height - pad - ratio * (height - pad * 2);
          return (
            <line
              key={ratio}
              x1={pad}
              x2={width - pad}
              y1={y}
              y2={y}
              stroke="currentColor"
              className="text-slate-200 dark:text-slate-800"
              strokeDasharray="4 4"
            />
          );
        })}
        {dlPath && (
          <path
            d={dlPath}
            fill="none"
            stroke="#3b82f6"
            strokeWidth="2.5"
            strokeLinejoin="round"
          />
        )}
        {ulPath && (
          <path
            d={ulPath}
            fill="none"
            stroke="#10b981"
            strokeWidth="2"
            strokeLinejoin="round"
          />
        )}
      </svg>
    </div>
  );
};
