"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { LayoutDashboard, GitBranch, Scan, BookOpen, Settings, LogOut, FileText, Plug, TrendingUp, Users, MessageSquare, Database, ShieldAlert, Bell, Network, Globe, ListChecks, Sun, Moon } from "lucide-react";
import { logout } from "@/lib/auth";
import LogoMark from "@/components/ui/LogoMark";
import { api } from "@/lib/api";
import { useTheme } from "@/lib/theme";

const nav = [
  { href: "/dashboard", icon: LayoutDashboard, label: "Dashboard" },
  { href: "/guide", icon: ListChecks, label: "Setup Guide" },
  { href: "/trends", icon: TrendingUp, label: "Trends" },
  { href: "/scans", icon: Scan, label: "Scans" },
  { href: "/inventory", icon: Database, label: "Inventory" },
  { href: "/vulnerabilities", icon: ShieldAlert, label: "Vulnerabilities" },
  { href: "/alerts", icon: Bell, label: "Alerts" },
  { href: "/network", icon: Network, label: "Network" },
  { href: "/integrations", icon: Plug, label: "Integrations" },
  { href: "/members", icon: Users, label: "Team" },
  { href: "/attack-paths", icon: GitBranch, label: "Attack Paths" },
  { href: "/templates", icon: BookOpen, label: "Templates" },
  { href: "/report", icon: FileText, label: "Board Report" },
  { href: "/settings", icon: Settings, label: "Settings" },
];

export default function Sidebar({
  chatOpen,
  onOpenChat,
}: {
  chatOpen: boolean;
  onOpenChat: () => void;
}) {
  const pathname = usePathname();
  const [tenantName, setTenantName] = useState<string>("");
  const [isOwner, setIsOwner] = useState(false);
  const { theme, toggle } = useTheme();

  useEffect(() => {
    api.getMe().then((me) => {
      setTenantName(me.tenant_name);
      setIsOwner(me.role === "owner");
    }).catch(() => {});
  }, []);

  async function handleSignOut() {
    await logout();
    window.location.href = "/login";
  }

  return (
    <aside className="w-60 flex-shrink-0 flex flex-col border-r border-gray-200 dark:border-gray-800 h-screen sticky top-0"
      style={{ background: "var(--surface)" }}>
      <div className="px-6 py-4 border-b border-gray-200 dark:border-gray-800">
        <a href="https://pathdefend.com" target="_blank" rel="noopener noreferrer" className="flex items-center gap-2 hover:opacity-80 transition-opacity mb-2">
          <LogoMark size={24} />
          <span className="font-bold text-sm"><span className="text-blue-600 dark:text-blue-300">Path</span><span className="text-gray-900 dark:text-white">Defend</span></span>
        </a>
        {tenantName && (
          <div className="text-xs text-gray-500 dark:text-gray-400 truncate pl-0.5" title={tenantName}>{tenantName}</div>
        )}
      </div>

      <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
        {nav.slice(0, 10).map(({ href, icon: Icon, label }) => {
          const active = pathname === href || pathname.startsWith(href + "/");
          return (
            <Link
              key={href}
              href={href}
              className={`flex items-center gap-3 px-3 py-2 rounded-lg text-sm transition-colors ${
                active
                  ? "bg-blue-600/20 text-blue-400 border border-blue-600/30"
                  : "text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800"
              }`}
            >
              <Icon size={16} />
              {label}
            </Link>
          );
        })}

        {/* Opens the docked chat panel (see ChatPanel) instead of navigating
            away — chat should stay alongside whatever page you're on. */}
        <button
          onClick={onOpenChat}
          className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-sm transition-colors ${
            chatOpen
              ? "bg-blue-600/20 text-blue-400 border border-blue-600/30"
              : "text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800"
          }`}
        >
          <MessageSquare size={16} />
          Chatbot
        </button>

        {nav.slice(10).map(({ href, icon: Icon, label }) => {
          const active = pathname === href || pathname.startsWith(href + "/");
          return (
            <Link
              key={href}
              href={href}
              className={`flex items-center gap-3 px-3 py-2 rounded-lg text-sm transition-colors ${
                active
                  ? "bg-blue-600/20 text-blue-400 border border-blue-600/30"
                  : "text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800"
              }`}
            >
              <Icon size={16} />
              {label}
            </Link>
          );
        })}
      </nav>

      {isOwner && (
        <div className="px-3 pb-1">
          <Link
            href="/admin"
            className={`flex items-center gap-3 px-3 py-2 rounded-lg text-sm transition-colors ${
              pathname.startsWith("/admin")
                ? "bg-blue-600/20 text-blue-400 border border-blue-600/30"
                : "text-gray-500 dark:text-gray-600 hover:text-gray-700 dark:hover:text-gray-300 hover:bg-gray-100 dark:hover:bg-gray-800"
            }`}
          >
            <Globe size={16} />
            Chat Leads
          </Link>
        </div>
      )}

      <div className="p-3 border-t border-gray-200 dark:border-gray-800 space-y-1">
        <button
          onClick={toggle}
          className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800 w-full transition-colors"
        >
          {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
          {theme === "dark" ? "Light Mode" : "Dark Mode"}
        </button>
        <button
          onClick={handleSignOut}
          className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800 w-full transition-colors"
        >
          <LogOut size={16} />
          Sign Out
        </button>
      </div>
    </aside>
  );
}
