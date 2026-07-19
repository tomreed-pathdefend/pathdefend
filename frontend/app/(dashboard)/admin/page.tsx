"use client";
import { useState, useEffect } from "react";
import { MessageSquare, ChevronDown, ChevronRight, Globe } from "lucide-react";
import { api } from "@/lib/api";

type ChatMessage = { role: "user" | "assistant"; content: string; ts: string };

type Session = {
  id: string;
  session_id: string;
  page: string;
  message_count: number;
  first_message: string;
  created_at: string;
  last_message_at: string;
  messages: ChatMessage[];
};

function timeAgo(iso: string) {
  const diff = Date.now() - new Date(iso).getTime();
  const m = Math.floor(diff / 60000);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

function PageBadge({ page }: { page: string }) {
  const colors: Record<string, string> = {
    homepage: "bg-blue-900 text-blue-300",
    login: "bg-purple-900 text-purple-300",
    register: "bg-green-900 text-green-300",
  };
  return (
    <span className={`text-xs px-2 py-0.5 rounded-full font-medium ${colors[page] ?? "bg-white dark:bg-gray-800 text-gray-500 dark:text-gray-400"}`}>
      {page}
    </span>
  );
}

function SessionRow({ session }: { session: Session }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden">
      <button
        onClick={() => setOpen(o => !o)}
        className="w-full flex items-center gap-3 px-4 py-3 hover:bg-gray-800/40 transition-colors text-left"
      >
        <span className="text-gray-500 dark:text-gray-600 flex-shrink-0">
          {open ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
        </span>
        <PageBadge page={session.page} />
        <span className="flex-1 text-sm text-gray-700 dark:text-gray-300 truncate">{session.first_message}</span>
        <span className="text-xs text-gray-500 dark:text-gray-600 flex-shrink-0 mr-2">
          {session.message_count} msgs
        </span>
        <span className="text-xs text-gray-500 dark:text-gray-600 flex-shrink-0">
          {timeAgo(session.last_message_at)}
        </span>
      </button>

      {open && (
        <div className="px-4 pb-4 space-y-2 border-t border-gray-200 dark:border-gray-800 pt-3" style={{ background: "#0a0f1e" }}>
          {session.messages.map((m, i) => (
            <div key={i} className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}>
              <div className={`max-w-[85%] rounded-xl px-3 py-2 text-sm leading-relaxed whitespace-pre-wrap ${
                m.role === "user"
                  ? "bg-blue-700 text-white"
                  : "bg-white dark:bg-gray-800 text-gray-200 border border-gray-300 dark:border-gray-700"
              }`}>
                {m.content}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default function AdminChatLeadsPage() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    api.getPublicChatSessions()
      .then(data => {
        setSessions((data.items ?? []) as Session[]);
        setTotal(data.total ?? 0);
      })
      .catch(() => setError("Failed to load sessions. Make sure you are an owner."))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="p-6 max-w-4xl mx-auto">
      <div className="flex items-center gap-3 mb-6">
        <Globe size={20} className="text-blue-400" />
        <div>
          <h1 className="text-xl font-semibold text-gray-900 dark:text-white">Public Chat Leads</h1>
          <p className="text-sm text-gray-500">Visitor conversations from the marketing pages</p>
        </div>
        <span className="ml-auto text-sm text-gray-500">{total} total sessions</span>
      </div>

      {/* Stats */}
      {sessions.length > 0 && (
        <div className="grid grid-cols-3 gap-4 mb-6">
          {(["homepage", "login", "register"] as const).map(p => {
            const count = sessions.filter(s => s.page === p).length;
            return (
              <div key={p} className="border border-gray-200 dark:border-gray-800 rounded-xl p-4" style={{ background: "var(--surface)" }}>
                <p className="text-2xl font-bold text-gray-900 dark:text-white">{count}</p>
                <p className="text-xs text-gray-500 mt-1 capitalize">{p}</p>
              </div>
            );
          })}
        </div>
      )}

      {loading && <p className="text-gray-500 text-sm">Loading...</p>}
      {error && <p className="text-red-400 text-sm">{error}</p>}

      <div className="space-y-2">
        {sessions.map(s => <SessionRow key={s.id} session={s} />)}
        {!loading && sessions.length === 0 && !error && (
          <div className="text-center py-16 text-gray-500 dark:text-gray-600">
            <MessageSquare size={32} className="mx-auto mb-3 opacity-40" />
            <p className="text-sm">No visitor conversations yet.</p>
          </div>
        )}
      </div>
    </div>
  );
}
