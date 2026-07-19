"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Shield, LayoutDashboard, GitBranch, Scan, BookOpen, Settings, LogOut } from "lucide-react";
import { logout } from "@/lib/auth";

const nav = [
  { href: "/dashboard", icon: LayoutDashboard, label: "Dashboard" },
  { href: "/scans", icon: Scan, label: "Scans" },
  { href: "/attack-paths", icon: GitBranch, label: "Attack Paths" },
  { href: "/templates", icon: BookOpen, label: "Templates" },
  { href: "/settings", icon: Settings, label: "Settings" },
];

export default function Sidebar() {
  const pathname = usePathname();

  async function handleSignOut() {
    await logout();
    window.location.href = "/login";
  }

  return (
    <aside className="w-60 flex-shrink-0 flex flex-col border-r border-gray-800 h-screen sticky top-0"
      style={{ background: "var(--surface)" }}>
      <div className="px-6 py-5 border-b border-gray-800 flex items-center gap-2">
        <Shield className="text-blue-500" size={22} />
        <span className="font-bold text-white">PathDefend</span>
      </div>

      <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
        {nav.map(({ href, icon: Icon, label }) => {
          const active = pathname === href || pathname.startsWith(href + "/");
          return (
            <Link
              key={href}
              href={href}
              className={`flex items-center gap-3 px-3 py-2 rounded-lg text-sm transition-colors ${
                active
                  ? "bg-blue-600/20 text-blue-400 border border-blue-600/30"
                  : "text-gray-400 hover:text-white hover:bg-gray-800"
              }`}
            >
              <Icon size={16} />
              {label}
            </Link>
          );
        })}
      </nav>

      <div className="p-3 border-t border-gray-800">
        <button
          onClick={handleSignOut}
          className="flex items-center gap-3 px-3 py-2 rounded-lg text-sm text-gray-400 hover:text-white hover:bg-gray-800 w-full transition-colors"
        >
          <LogOut size={16} />
          Sign Out
        </button>
      </div>
    </aside>
  );
}
