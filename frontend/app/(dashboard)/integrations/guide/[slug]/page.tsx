"use client";
import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { ArrowLeft, Loader2 } from "lucide-react";

const GUIDE_TITLES: Record<string, string> = {
  "microsoft-defender-endpoint": "Microsoft Defender for Endpoint",
  "microsoft-intune": "Microsoft Intune",
  "microsoft-defender-vuln": "Defender Vulnerability Management",
  "microsoft-defender-alerts": "Microsoft Defender Alerts",
  "azure-ad": "Azure AD / Entra ID",
  "google-chrome-management": "Google Chrome Management",
  "google-workspace": "Google Workspace",
  "active-directory": "Active Directory (On-Premises)",
  "cisco-meraki": "Cisco Meraki",
  "tenable": "Tenable",
  "fortigate": "FortiGate",
};

export default function IntegrationGuidePage() {
  const params = useParams<{ slug: string }>();
  const slug = params.slug;
  const [markdown, setMarkdown] = useState<string | null>(null);
  const [error, setError] = useState(false);

  useEffect(() => {
    if (!slug) return;
    fetch(`/integration-guides/${slug}.md`)
      .then((r) => {
        if (!r.ok) throw new Error("Not found");
        return r.text();
      })
      .then(setMarkdown)
      .catch(() => setError(true));
  }, [slug]);

  return (
    <div className="max-w-3xl mx-auto">
      {/* Back nav */}
      <Link
        href="/integrations"
        className="inline-flex items-center gap-1.5 text-sm text-gray-500 hover:text-gray-900 dark:hover:text-white mb-6 transition-colors"
      >
        <ArrowLeft size={14} />
        Back to Integrations
      </Link>

      {/* Loading */}
      {!markdown && !error && (
        <div className="flex items-center gap-2 text-sm text-gray-500 py-12">
          <Loader2 size={16} className="animate-spin" />
          Loading guide…
        </div>
      )}

      {/* Error */}
      {error && (
        <div className="border border-red-600/30 bg-red-600/5 rounded-xl p-6 text-sm text-red-400">
          Guide not found for <code className="font-mono">{slug}</code>.
        </div>
      )}

      {/* Content */}
      {markdown && (
        <article className="prose prose-invert prose-sm max-w-none
          prose-headings:font-semibold prose-headings:text-white
          prose-h1:text-2xl prose-h1:mb-2
          prose-h2:text-base prose-h2:mt-8 prose-h2:mb-3 prose-h2:border-b prose-h2:border-gray-800 prose-h2:pb-2
          prose-h3:text-sm prose-h3:mt-6 prose-h3:mb-2
          prose-p:text-gray-300 prose-p:leading-relaxed
          prose-li:text-gray-300
          prose-strong:text-white
          prose-code:text-blue-300 prose-code:bg-gray-900 prose-code:px-1 prose-code:py-0.5 prose-code:rounded prose-code:text-xs prose-code:font-mono
          prose-pre:bg-gray-950 prose-pre:border prose-pre:border-gray-800 prose-pre:rounded-xl prose-pre:text-xs
          prose-pre:text-green-300
          prose-table:text-sm prose-td:text-gray-300 prose-th:text-gray-400 prose-th:text-xs
          prose-thead:border-gray-700 prose-tr:border-gray-800
          prose-blockquote:border-l-blue-500 prose-blockquote:text-gray-400 prose-blockquote:bg-blue-600/5 prose-blockquote:rounded-r-lg prose-blockquote:py-1
          prose-hr:border-gray-800
          prose-a:text-blue-400 hover:prose-a:text-blue-300
        ">
          <ReactMarkdown remarkPlugins={[remarkGfm]}>{markdown}</ReactMarkdown>
        </article>
      )}

      {/* Footer CTA */}
      {markdown && (
        <div className="mt-10 pt-6 border-t border-gray-800 flex items-center justify-between">
          <Link
            href="/integrations"
            className="inline-flex items-center gap-1.5 text-sm text-gray-500 hover:text-gray-900 dark:hover:text-white transition-colors"
          >
            <ArrowLeft size={14} />
            All integrations
          </Link>
          <Link
            href="/scans"
            className="inline-flex items-center gap-2 bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium px-4 py-2 rounded-lg transition-colors"
          >
            Upload scan data instead →
          </Link>
        </div>
      )}
    </div>
  );
}
