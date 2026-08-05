"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import Sidebar from "@/components/dashboard/Sidebar";
import ChatPanel from "@/components/chat/ChatPanel";
import { refreshToken, forceLogout } from "@/lib/auth";

const CHAT_WIDTH_KEY = "pathdefend_chat_width";
const DEFAULT_CHAT_WIDTH = 400;

export default function DashboardLayout({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const [chatOpen, setChatOpen] = useState(false);
  // Panel state lives here (not in the chatbot page) so it persists across
  // client-side navigation between dashboard routes — this layout doesn't
  // remount when the user moves from e.g. Attack Paths to Vulnerabilities.
  // Lazy-initialized from localStorage; the panel starts closed so this
  // value doesn't affect anything painted before hydration finishes.
  const [chatWidth, setChatWidth] = useState<number>(() => {
    if (typeof window === "undefined") return DEFAULT_CHAT_WIDTH;
    return Number(localStorage.getItem(CHAT_WIDTH_KEY)) || DEFAULT_CHAT_WIDTH;
  });

  function handleChatWidthChange(width: number) {
    setChatWidth(width);
    localStorage.setItem(CHAT_WIDTH_KEY, String(width));
  }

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
      <Sidebar chatOpen={chatOpen} onOpenChat={() => setChatOpen(true)} />
      <main className="flex-1 overflow-y-auto p-8">
        {children}
      </main>
      <ChatPanel
        isOpen={chatOpen}
        onToggle={() => setChatOpen((v) => !v)}
        width={chatWidth}
        onWidthChange={handleChatWidthChange}
        defaultWidth={DEFAULT_CHAT_WIDTH}
      />
    </div>
  );
}
