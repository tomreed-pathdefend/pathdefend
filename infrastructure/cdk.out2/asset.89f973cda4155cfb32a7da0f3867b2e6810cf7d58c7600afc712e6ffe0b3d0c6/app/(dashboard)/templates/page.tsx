"use client";
import { BookOpen, ChevronRight, Lock, Globe } from "lucide-react";

const templates = [
  {
    id: "t1",
    industry: "Healthcare",
    name: "HIPAA-Compliant Hospital Network",
    description: "Multi-site hospital network with EHR systems, medical devices, and strict HIPAA segmentation requirements.",
    nodes: 48,
    paths: 23,
    compliance: ["HIPAA", "HITECH"],
    isPro: false,
  },
  {
    id: "t2",
    industry: "Finance",
    name: "Retail Bank Core Infrastructure",
    description: "PCI-DSS compliant banking environment with ATM networks, core banking systems, and payment processing.",
    nodes: 62,
    paths: 41,
    compliance: ["PCI-DSS", "SOX", "GLBA"],
    isPro: false,
  },
  {
    id: "t3",
    industry: "Manufacturing",
    name: "Industrial OT/IT Network",
    description: "Manufacturing plant with IT/OT convergence, SCADA systems, and industrial control network segmentation.",
    nodes: 35,
    paths: 18,
    compliance: ["IEC 62443", "NIST CSF"],
    isPro: false,
  },
  {
    id: "t4",
    industry: "Retail",
    name: "E-Commerce Platform",
    description: "Modern e-commerce stack with CDN, microservices, POS integration, and cardholder data environment.",
    nodes: 29,
    paths: 15,
    compliance: ["PCI-DSS"],
    isPro: false,
  },
  {
    id: "t5",
    industry: "Government",
    name: "Federal Agency Network",
    description: "FedRAMP-aligned government agency with classified/unclassified network separation and zero-trust architecture.",
    nodes: 71,
    paths: 54,
    compliance: ["FedRAMP", "FISMA", "NIST 800-53"],
    isPro: true,
  },
  {
    id: "t6",
    industry: "Finance",
    name: "Crypto Exchange Infrastructure",
    description: "Hot/cold wallet architecture, trading engine, and regulatory compliance for digital asset exchanges.",
    nodes: 44,
    paths: 28,
    compliance: ["SOC 2", "ISO 27001"],
    isPro: true,
  },
];

const industryColors: Record<string, string> = {
  Healthcare: "bg-green-600/20 text-green-400",
  Finance: "bg-blue-600/20 text-blue-400",
  Manufacturing: "bg-orange-600/20 text-orange-400",
  Retail: "bg-purple-600/20 text-purple-400",
  Government: "bg-gray-600/20 text-gray-400",
};

export default function TemplatesPage() {
  return (
    <div>
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-white mb-1">Industry Templates</h1>
        <p className="text-gray-400 text-sm">Pre-built network architectures to explore attack paths by industry.</p>
      </div>

      <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-5">
        {templates.map((t) => (
          <div
            key={t.id}
            className="border border-gray-800 rounded-xl p-6 flex flex-col hover:border-gray-700 transition-colors relative overflow-hidden"
            style={{ background: "var(--surface)" }}
          >
            {t.isPro && (
              <div className="absolute top-4 right-4 flex items-center gap-1 text-xs text-amber-400 bg-amber-600/10 border border-amber-600/20 px-2 py-0.5 rounded-full">
                <Lock size={10} /> Pro
              </div>
            )}

            <div className="flex items-center gap-3 mb-4">
              <div className="w-9 h-9 rounded-lg bg-gray-800 flex items-center justify-center">
                <BookOpen size={16} className="text-blue-400" />
              </div>
              <span className={`text-xs px-2 py-0.5 rounded font-semibold ${industryColors[t.industry] ?? ""}`}>
                {t.industry}
              </span>
            </div>

            <h3 className="font-semibold text-white mb-2">{t.name}</h3>
            <p className="text-sm text-gray-400 leading-relaxed flex-1 mb-5">{t.description}</p>

            <div className="flex items-center gap-4 text-xs text-gray-500 mb-5">
              <span>{t.nodes} nodes</span>
              <span>{t.paths} attack paths</span>
            </div>

            <div className="flex flex-wrap gap-1.5 mb-5">
              {t.compliance.map((c) => (
                <span key={c} className="text-xs bg-gray-800 text-gray-400 px-2 py-0.5 rounded">
                  {c}
                </span>
              ))}
            </div>

            <button
              className={`flex items-center justify-center gap-2 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                t.isPro
                  ? "border border-gray-700 text-gray-500 cursor-not-allowed"
                  : "border border-blue-600/50 text-blue-400 hover:bg-blue-600/10"
              }`}
              disabled={t.isPro}
            >
              {t.isPro ? (
                <><Lock size={13} /> Upgrade to Pro</>
              ) : (
                <><Globe size={13} /> Explore Template <ChevronRight size={13} /></>
              )}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
