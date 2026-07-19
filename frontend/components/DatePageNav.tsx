"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Server, ShieldAlert, Bell, Network, GitBranch, ScanLine } from "lucide-react";

const PAGES = [
  { href: "/inventory",       label: "Inventory",     Icon: Server },
  { href: "/vulnerabilities", label: "Vulns",         Icon: ShieldAlert },
  { href: "/alerts",          label: "Alerts",        Icon: Bell },
  { href: "/network",         label: "Network",       Icon: Network },
  { href: "/attack-paths",    label: "Attack Paths",  Icon: GitBranch },
  { href: "/scans",           label: "Scans",         Icon: ScanLine },
];

export default function DatePageNav({ date }: { date: string }) {
  const pathname = usePathname();

  return (
    <div className="flex flex-wrap items-center gap-1.5 mb-5">
      {PAGES.map(({ href, label, Icon }) => {
        const isActive = pathname === href;
        const url = date ? `${href}?date=${date}` : href;
        return isActive ? (
          <span
            key={href}
            className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-blue-600 text-white"
          >
            <Icon size={11} />
            {label}
          </span>
        ) : (
          <Link
            key={href}
            href={url}
            className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium border border-gray-300 dark:border-gray-700 text-gray-600 dark:text-gray-400 hover:border-blue-500 hover:text-blue-500 dark:hover:border-blue-400 dark:hover:text-blue-400 transition-colors"
          >
            <Icon size={11} />
            {label}
          </Link>
        );
      })}
      {date && (
        <span className="ml-1 text-xs text-gray-400 dark:text-gray-500">— {date}</span>
      )}
    </div>
  );
}
