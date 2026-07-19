"use client";
import { useState, useEffect } from "react";
import { useRouter } from "next/navigation";
import { BookOpen, ChevronRight, Globe, Loader2, AlertTriangle } from "lucide-react";
import { api, type Template } from "@/lib/api";

const industryColors: Record<string, string> = {
  education: "bg-yellow-600/20 text-yellow-400",
};

function TemplateCard({
  t,
  loadingId,
  onLoad,
  highlight,
}: {
  t: Template;
  loadingId: string | null;
  onLoad: (id: string) => void;
  highlight: boolean;
}) {
  return (
    <div
      className={`border rounded-xl p-6 flex flex-col transition-colors ${
        highlight
          ? "border-blue-600/50 bg-blue-600/5 hover:border-blue-500/70"
          : "border-gray-200 dark:border-gray-800 hover:border-gray-700"
      }`}
      style={highlight ? {} : { background: "var(--surface)" }}
    >
      <div className="flex items-center gap-3 mb-4">
        <div className={`w-9 h-9 rounded-lg flex items-center justify-center ${highlight ? "bg-blue-600/20" : "bg-white dark:bg-gray-800"}`}>
          <BookOpen size={16} className="text-blue-400" />
        </div>
        <span className={`text-xs px-2 py-0.5 rounded font-semibold ${industryColors[t.industry] ?? ""}`}>
          {t.industry === "education" ? "K-12" : t.industry.charAt(0).toUpperCase() + t.industry.slice(1)}
        </span>
        {highlight && (
          <span className="text-xs bg-blue-600 text-white px-2 py-0.5 rounded-full font-semibold">Start Here</span>
        )}
      </div>

      <h3 className="font-semibold text-gray-900 dark:text-white mb-2">{t.name}</h3>
      <p className="text-sm text-gray-500 dark:text-gray-400 leading-relaxed flex-1 mb-4">{t.description}</p>

      {highlight && (
        <div className="flex items-center gap-2 text-xs text-amber-400 bg-amber-600/10 border border-amber-600/20 rounded-lg px-3 py-2 mb-4">
          <AlertTriangle size={12} className="flex-shrink-0" />
          Includes the PowerSchool breach attack path (AP-K12-003)
        </div>
      )}

      <div className="flex items-center gap-4 text-xs text-gray-500 mb-4">
        <span>{t.node_count} nodes</span>
        <span>{t.path_count} attack paths</span>
      </div>

      <div className="flex flex-wrap gap-1.5 mb-5">
        {t.compliance_frameworks.map((c) => (
          <span key={c} className="text-xs bg-white dark:bg-gray-800 text-gray-500 dark:text-gray-400 px-2 py-0.5 rounded">
            {c}
          </span>
        ))}
      </div>

      <button
        onClick={() => onLoad(t.id)}
        disabled={loadingId === t.id}
        className={`flex items-center justify-center gap-2 py-2.5 rounded-lg text-sm font-medium transition-colors disabled:opacity-50 disabled:cursor-wait ${
          highlight
            ? "bg-blue-600 hover:bg-blue-500 text-white"
            : "border border-blue-600/50 text-blue-400 hover:bg-blue-600/10"
        }`}
      >
        {loadingId === t.id ? (
          <><Loader2 size={13} className="animate-spin" /> Loading...</>
        ) : (
          <><Globe size={13} /> Explore Template <ChevronRight size={13} /></>
        )}
      </button>
    </div>
  );
}

export default function TemplatesPage() {
  const router = useRouter();
  const [templates, setTemplates] = useState<Template[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadingId, setLoadingId] = useState<string | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api.getTemplates()
      .then(setTemplates)
      .catch(() => setError("Failed to load templates."))
      .finally(() => setLoading(false));
  }, []);

  async function handleLoad(id: string) {
    setLoadingId(id);
    try {
      const { scan_id } = await api.loadTemplate(id);
      router.push(`/attack-paths?scanId=${scan_id}`);
    } catch {
      setError("Failed to load template. Please try again.");
      setLoadingId(null);
    }
  }

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <Loader2 size={24} className="animate-spin text-gray-500" />
      </div>
    );
  }

  const k12 = templates.filter((t) => t.industry === "education");

  return (
    <div>
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-gray-900 dark:text-white mb-1">Attack Path Templates</h1>
        <p className="text-gray-500 dark:text-gray-400 text-sm">
          Start with the K-12 School District template — built from real attack patterns including the December 2024 PowerSchool breach.
          Load it in one click, no data upload required.
        </p>
      </div>

      {error && (
        <p className="mb-6 text-sm text-red-400 bg-red-600/10 border border-red-600/20 rounded-lg px-4 py-3">{error}</p>
      )}

      {/* K-12 section */}
      <div className="mb-10">
        <div className="flex items-center gap-3 mb-4">
          <span className="text-xs font-semibold text-blue-400 uppercase tracking-wider">Recommended for K-12 Districts</span>
          <div className="flex-1 h-px bg-blue-600/20" />
        </div>
        <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-5">
          {k12.map((t) => (
            <TemplateCard key={t.id} t={t} loadingId={loadingId} onLoad={handleLoad} highlight={true} />
          ))}
        </div>
      </div>

    </div>
  );
}
