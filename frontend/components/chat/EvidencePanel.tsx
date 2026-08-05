"use client";
import type { EvidenceStage } from "@/lib/useChatSession";

const LIKELIHOOD_COLOR: Record<string, string> = {
  High: "text-red-400",
  Medium: "text-yellow-400",
  Low: "text-green-400",
};

export default function EvidencePanel({ stages }: { stages: EvidenceStage[] }) {
  return (
    <div className="mt-3 space-y-3">
      {stages.map((stage, i) => {
        const facts    = stage.facts ?? [];
        const hyps     = stage.hypotheses ?? [];
        const inferred = hyps.filter(h => (h.tier ?? "inferred") === "inferred");
        const general  = hyps.filter(h => h.tier === "general_technique");
        return (
          <div key={i} className="rounded-lg border border-gray-300 dark:border-gray-700 bg-gray-900/60 p-3">
            <div className="flex items-start justify-between gap-3 mb-3">
              <span className="text-xs font-semibold text-gray-700 dark:text-gray-300 leading-tight">{stage.label}</span>
              {stage.confidence !== undefined && (
                <span className="text-xs text-gray-500 tabular-nums flex-shrink-0">{stage.confidence}% confidence</span>
              )}
            </div>

            {facts.length > 0 && (
              <div className="mb-2.5">
                <p className="text-[10px] uppercase tracking-wider text-green-500 font-semibold mb-1">✅ Observed</p>
                <ul className="space-y-0.5">
                  {facts.map((f, j) => (
                    <li key={j} className="flex gap-1.5 text-xs text-gray-500 dark:text-gray-400">
                      <span className="text-green-500 flex-shrink-0">✓</span>
                      <span><span className="text-gray-500 mr-1">[{f.source}]</span>{f.text}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {inferred.length > 0 && (
              <div className="mb-2.5">
                <p className="text-[10px] uppercase tracking-wider text-yellow-500 font-semibold mb-1">🟨 Inferred</p>
                <ul className="space-y-0.5">
                  {inferred.map((h, j) => (
                    <li key={j} className="flex gap-1.5 text-xs text-gray-500 dark:text-gray-400">
                      <span className="text-yellow-500 flex-shrink-0">⚬</span>
                      <span>
                        {h.text}
                        <span className={`ml-1.5 font-medium ${LIKELIHOOD_COLOR[h.likelihood] ?? "text-gray-500"}`}>[{h.likelihood}]</span>
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {general.length > 0 && (
              <div className="mb-2.5">
                <p className="text-[10px] uppercase tracking-wider text-gray-500 font-semibold mb-1">⚪ General Technique</p>
                <ul className="space-y-0.5">
                  {general.map((h, j) => (
                    <li key={j} className="flex gap-1.5 text-xs text-gray-500 italic">
                      <span className="flex-shrink-0">⚬</span>
                      <span>
                        {h.text}
                        <span className={`ml-1.5 not-italic font-medium ${LIKELIHOOD_COLOR[h.likelihood] ?? "text-gray-500"}`}>[{h.likelihood}]</span>
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {(stage.invalidators?.length ?? 0) > 0 && (
              <div>
                <p className="text-[10px] uppercase tracking-wider text-red-500/70 font-semibold mb-1">What Could Change This Conclusion</p>
                <ul className="space-y-0.5">
                  {stage.invalidators!.map((inv, j) => (
                    <li key={j} className="flex gap-1.5 text-xs text-gray-500">
                      <span className="text-red-500/60 flex-shrink-0">✕</span>
                      <span>{inv}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
