import Link from "next/link";
import { Shield, GitBranch, Scan, BookOpen, ChevronRight, Lock, Zap, Globe } from "lucide-react";

const features = [
  {
    icon: Scan,
    title: "Agentless Cloud Scanning",
    description: "Connect your AWS, Azure, or GCP account via read-only API. No agents to install, no code changes required.",
  },
  {
    icon: GitBranch,
    title: "Attack Path Visualization",
    description: "Graph-based engine maps every possible path an attacker could take from entry point to critical assets.",
  },
  {
    icon: Zap,
    title: "Breach & Attack Simulation",
    description: "Simulate real-world attack scenarios against your infrastructure before adversaries do.",
  },
  {
    icon: BookOpen,
    title: "Industry Templates",
    description: "Pre-built network templates for Healthcare, Finance, Manufacturing, Retail, and Government to accelerate your defense strategy.",
  },
];

const industries = ["Healthcare", "Finance", "Manufacturing", "Retail", "Government"];

const plans = [
  {
    name: "Free",
    price: "$0",
    description: "Explore industry templates and learn attack defense strategies.",
    features: ["5 industry network templates", "Attack path playground", "Community support"],
    cta: "Get Started",
    href: "/login",
    highlight: false,
  },
  {
    name: "Pro",
    price: "$299",
    period: "/mo",
    description: "Connect your own cloud and get real-time attack path analysis.",
    features: ["Everything in Free", "1 cloud account (AWS/Azure/GCP)", "Real-time scanning", "Vulnerability prioritization", "Email support"],
    cta: "Start Free Trial",
    href: "/login",
    highlight: true,
  },
  {
    name: "Enterprise",
    price: "Custom",
    description: "Full platform for large teams with custom templates and white-label options.",
    features: ["Everything in Pro", "Unlimited cloud accounts", "Custom industry templates", "White-label dashboard", "SSO/SAML", "Dedicated support"],
    cta: "Contact Sales",
    href: "#",
    highlight: false,
  },
];

export default function LandingPage() {
  return (
    <div className="min-h-screen" style={{ background: "var(--background)", color: "var(--text-primary)" }}>
      {/* Nav */}
      <header className="border-b border-gray-800 sticky top-0 z-50 backdrop-blur-sm" style={{ background: "rgba(10,15,30,0.85)" }}>
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Shield className="text-blue-500" size={22} />
            <span className="font-bold text-white text-lg">PathDefend</span>
          </div>
          <nav className="hidden md:flex items-center gap-8 text-sm text-gray-400">
            <a href="#features" className="hover:text-white transition-colors">Features</a>
            <a href="#industries" className="hover:text-white transition-colors">Templates</a>
            <a href="#pricing" className="hover:text-white transition-colors">Pricing</a>
          </nav>
          <div className="flex items-center gap-3">
            <Link href="/login" className="text-sm text-gray-400 hover:text-white transition-colors">
              Sign In
            </Link>
            <Link href="/login" className="text-sm bg-blue-600 hover:bg-blue-500 text-white px-4 py-2 rounded-lg transition-colors">
              Get Started
            </Link>
          </div>
        </div>
      </header>

      {/* Hero */}
      <section className="max-w-7xl mx-auto px-6 pt-24 pb-20 text-center">
        <div className="inline-flex items-center gap-2 bg-blue-600/10 border border-blue-600/20 rounded-full px-4 py-1.5 text-blue-400 text-sm mb-8">
          <Lock size={14} />
          Agentless • Multi-Cloud • Graph-Based
        </div>
        <h1 className="text-5xl md:text-6xl font-bold text-white mb-6 leading-tight">
          See Every Attack Path<br />
          <span className="text-blue-400">Before Attackers Do</span>
        </h1>
        <p className="text-xl text-gray-400 max-w-2xl mx-auto mb-10">
          PathDefend maps attack paths across your cloud infrastructure, simulates breaches,
          and prioritizes vulnerabilities — all without installing a single agent.
        </p>
        <div className="flex items-center justify-center gap-4 flex-wrap">
          <Link href="/login" className="bg-blue-600 hover:bg-blue-500 text-white px-8 py-3 rounded-lg font-medium transition-colors flex items-center gap-2">
            Start Free Trial <ChevronRight size={16} />
          </Link>
          <Link href="/login" className="border border-gray-700 hover:border-gray-500 text-gray-300 hover:text-white px-8 py-3 rounded-lg font-medium transition-colors">
            View Templates
          </Link>
        </div>
      </section>

      {/* Features */}
      <section id="features" className="max-w-7xl mx-auto px-6 py-20">
        <h2 className="text-3xl font-bold text-white text-center mb-4">Everything You Need to Defend</h2>
        <p className="text-gray-400 text-center mb-14 max-w-xl mx-auto">
          A complete attack path management platform built for modern cloud environments.
        </p>
        <div className="grid md:grid-cols-2 lg:grid-cols-4 gap-6">
          {features.map(({ icon: Icon, title, description }) => (
            <div key={title} className="border border-gray-800 rounded-xl p-6 hover:border-gray-700 transition-colors" style={{ background: "var(--surface)" }}>
              <div className="w-10 h-10 rounded-lg bg-blue-600/10 flex items-center justify-center mb-4">
                <Icon className="text-blue-400" size={20} />
              </div>
              <h3 className="font-semibold text-white mb-2">{title}</h3>
              <p className="text-sm text-gray-400 leading-relaxed">{description}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Industry Templates */}
      <section id="industries" className="border-y border-gray-800 py-20" style={{ background: "var(--surface)" }}>
        <div className="max-w-7xl mx-auto px-6 text-center">
          <div className="inline-flex items-center gap-2 text-blue-400 text-sm mb-4">
            <Globe size={14} /> Industry-Specific Defense Templates
          </div>
          <h2 className="text-3xl font-bold text-white mb-4">Learn Defense by Industry</h2>
          <p className="text-gray-400 max-w-2xl mx-auto mb-10">
            Pre-built network templates modeled after real industry architectures. Understand how attackers think,
            then apply those lessons to your own environment.
          </p>
          <div className="flex flex-wrap justify-center gap-3">
            {industries.map((industry) => (
              <span key={industry} className="bg-gray-800 border border-gray-700 text-gray-300 px-5 py-2 rounded-full text-sm font-medium">
                {industry}
              </span>
            ))}
          </div>
        </div>
      </section>

      {/* Pricing */}
      <section id="pricing" className="max-w-7xl mx-auto px-6 py-20">
        <h2 className="text-3xl font-bold text-white text-center mb-4">Simple, Transparent Pricing</h2>
        <p className="text-gray-400 text-center mb-14">Start free. Scale as you grow.</p>
        <div className="grid md:grid-cols-3 gap-6 max-w-5xl mx-auto">
          {plans.map((plan) => (
            <div
              key={plan.name}
              className={`border rounded-xl p-8 flex flex-col ${
                plan.highlight
                  ? "border-blue-600/50 bg-blue-600/5"
                  : "border-gray-800"
              }`}
              style={plan.highlight ? {} : { background: "var(--surface)" }}
            >
              {plan.highlight && (
                <div className="text-xs font-semibold text-blue-400 uppercase tracking-wider mb-3">Most Popular</div>
              )}
              <div className="mb-6">
                <h3 className="text-xl font-bold text-white mb-1">{plan.name}</h3>
                <div className="flex items-baseline gap-1">
                  <span className="text-3xl font-bold text-white">{plan.price}</span>
                  {plan.period && <span className="text-gray-400">{plan.period}</span>}
                </div>
                <p className="text-sm text-gray-400 mt-2">{plan.description}</p>
              </div>
              <ul className="space-y-3 flex-1 mb-8">
                {plan.features.map((f) => (
                  <li key={f} className="flex items-center gap-2 text-sm text-gray-300">
                    <div className="w-1.5 h-1.5 rounded-full bg-blue-500 flex-shrink-0" />
                    {f}
                  </li>
                ))}
              </ul>
              <Link
                href={plan.href}
                className={`text-center py-2.5 rounded-lg text-sm font-medium transition-colors ${
                  plan.highlight
                    ? "bg-blue-600 hover:bg-blue-500 text-white"
                    : "border border-gray-700 hover:border-gray-500 text-gray-300 hover:text-white"
                }`}
              >
                {plan.cta}
              </Link>
            </div>
          ))}
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-gray-800 py-10">
        <div className="max-w-7xl mx-auto px-6 flex flex-col md:flex-row items-center justify-between gap-4 text-sm text-gray-500">
          <div className="flex items-center gap-2">
            <Shield className="text-blue-500" size={16} />
            <span className="font-semibold text-gray-400">PathDefend</span>
          </div>
          <p>© {new Date().getFullYear()} PathDefend. All rights reserved.</p>
          <div className="flex gap-6">
            <a href="#" className="hover:text-gray-300 transition-colors">Privacy</a>
            <a href="#" className="hover:text-gray-300 transition-colors">Terms</a>
            <a href="#" className="hover:text-gray-300 transition-colors">Security</a>
          </div>
        </div>
      </footer>
    </div>
  );
}
