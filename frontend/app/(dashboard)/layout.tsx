"use client";
import { useEffect } from "react";
import { useRouter } from "next/navigation";
import Sidebar from "@/components/dashboard/Sidebar";
import { refreshToken, forceLogout } from "@/lib/auth";

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const router = useRouter();

  useEffect(() => {
    const token = localStorage.getItem("access_token");
    if (!token) {
      router.replace("/login");
      return;
    }
    // Decode JWT exp claim — no library needed, just base64
    try {
      const payload = JSON.parse(atob(token.split(".")[1]));
      if (Date.now() > payload.exp * 1000) {
        // Token is expired — attempt silent refresh before giving up
        refreshToken().then((newToken) => {
          if (!newToken) forceLogout();
        });
      }
    } catch {
      // Malformed token
      forceLogout();
    }
  }, [router]);

  return (
    <div className="flex h-screen overflow-hidden" style={{ background: "var(--background)" }}>
      <Sidebar />
      <main className="flex-1 overflow-y-auto p-8">
        {children}
      </main>
    </div>
  );
}
