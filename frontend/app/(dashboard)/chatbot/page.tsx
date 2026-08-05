"use client";
import { useEffect, useRef } from "react";
import { Trash2, Send, Plus, MessageSquare, ChevronDown, ChevronRight, Copy, Check, Download } from "lucide-react";
import { useChatSession } from "@/lib/useChatSession";
import EvidencePanel from "@/components/chat/EvidencePanel";

export default function ChatbotPage() {
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const session = useChatSession(textareaRef);
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [session.messages]);

  return (
    <div className="flex h-[calc(100vh-6rem)] border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden" style={{ background: "var(--surface)" }}>

      {/* Conversation sidebar */}
      <aside className="w-60 flex-shrink-0 border-r border-gray-200 dark:border-gray-800 flex flex-col">
        <div className="px-4 py-4 border-b border-gray-200 dark:border-gray-800 flex items-center justify-between">
          <span className="font-semibold text-gray-900 dark:text-white text-sm">Conversations</span>
          <button
            onClick={session.startNewConversation}
            className="p-1.5 rounded-lg text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
            title="New conversation"
          >
            <Plus size={14} />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-2 space-y-0.5">
          {session.loadingConvos ? (
            <p className="text-xs text-gray-500 text-center py-6">Loading...</p>
          ) : session.conversations.length === 0 ? (
            <p className="text-xs text-gray-500 text-center py-6">No conversations yet.</p>
          ) : (
            session.conversations.map((c) => (
              <div
                key={c.id}
                onClick={() => session.setActiveId(c.id)}
                className={`group flex items-center justify-between px-3 py-2 rounded-lg cursor-pointer text-sm transition-colors ${
                  session.activeId === c.id
                    ? "bg-blue-600/20 text-blue-400 border border-blue-600/30"
                    : "text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800"
                }`}
              >
                <span className="truncate flex-1 mr-1 text-xs">{c.title}</span>
                <button
                  onClick={(e) => session.handleDelete(c.id, e)}
                  className="opacity-0 group-hover:opacity-100 p-0.5 rounded text-gray-500 dark:text-gray-600 hover:text-red-400 flex-shrink-0 transition-all"
                >
                  <Trash2 size={11} />
                </button>
              </div>
            ))
          )}
        </div>
      </aside>

      {/* Message area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Header */}
        <div className="px-6 py-4 border-b border-gray-200 dark:border-gray-800 flex items-center gap-2">
          <MessageSquare size={15} className="text-blue-400 flex-shrink-0" />
          <span className="font-semibold text-gray-900 dark:text-white text-sm truncate">
            {session.activeId ? (session.conversations.find((c) => c.id === session.activeId)?.title ?? "Conversation") : "PathDefend AI"}
          </span>
        </div>

        {/* Messages */}
        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-4">
          {!session.activeId && session.messages.length === 0 && !session.streaming && (
            <div className="flex flex-col items-center justify-center h-full text-center gap-3">
              <MessageSquare size={36} className="text-gray-700" />
              <div>
                <p className="text-gray-700 dark:text-gray-300 text-sm font-medium">Ask PathDefend AI anything</p>
                <p className="text-gray-500 dark:text-gray-600 text-xs mt-1">About your attack surface, scan results, or remediations.</p>
              </div>
              <div className="mt-2 space-y-2 text-left">
                {[
                  "Which assets in my network are most at risk?",
                  "Explain the K-12 ransomware attack path",
                  "How should I prioritize patching?",
                ].map((q) => (
                  <button
                    key={q}
                    onClick={() => { session.setInput(q); textareaRef.current?.focus(); }}
                    className="block w-full text-left text-xs text-gray-500 hover:text-gray-700 dark:hover:text-gray-300 border border-gray-200 dark:border-gray-800 hover:border-gray-700 rounded-lg px-3 py-2 transition-colors"
                  >
                    {q}
                  </button>
                ))}
              </div>
            </div>
          )}

          {session.loadingMessages && (
            <p className="text-xs text-gray-500 text-center">Loading...</p>
          )}

          {session.messages.map((m) => (
            <div key={m.id} className={`group flex flex-col ${m.role === "user" ? "items-end" : "items-start"}`}>
              <div
                className={`max-w-[78%] rounded-2xl px-4 py-3 text-sm whitespace-pre-wrap leading-relaxed ${
                  m.role === "user"
                    ? "bg-blue-600 text-white rounded-br-sm"
                    : "bg-white dark:bg-gray-800 text-gray-100 rounded-bl-sm border border-gray-300 dark:border-gray-700"
                }`}
              >
                {m.content || (
                  <span className="inline-flex gap-1 items-center">
                    <span className="w-1.5 h-1.5 bg-gray-500 rounded-full animate-bounce" style={{ animationDelay: "0ms" }} />
                    <span className="w-1.5 h-1.5 bg-gray-500 rounded-full animate-bounce" style={{ animationDelay: "150ms" }} />
                    <span className="w-1.5 h-1.5 bg-gray-500 rounded-full animate-bounce" style={{ animationDelay: "300ms" }} />
                  </span>
                )}

                {/* Evidence button — only on assistant messages with content */}
                {m.role === "assistant" && m.content && (session.evidenceLoading[m.id] || m.id in session.evidenceMap) && (
                  <div className="mt-3 pt-2 border-t border-gray-300 dark:border-gray-700">
                    {session.evidenceLoading[m.id] ? (
                      <span className="text-xs text-gray-500 animate-pulse">
                        Analyzing evidence…
                      </span>
                    ) : (
                      <button
                        onClick={() =>
                          session.setEvidenceOpen((prev) => ({ ...prev, [m.id]: !prev[m.id] }))
                        }
                        className="flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300 transition-colors"
                      >
                        {session.evidenceOpen[m.id]
                          ? <ChevronDown size={12} />
                          : <ChevronRight size={12} />}
                        Why do you believe this?
                      </button>
                    )}
                    {session.evidenceOpen[m.id] && session.evidenceMap[m.id] && (
                      <EvidencePanel stages={session.evidenceMap[m.id]} />
                    )}
                  </div>
                )}
              </div>

              {/* Action buttons — appear on hover below the bubble */}
              {m.content && (
                <div className="mt-1 opacity-0 group-hover:opacity-100 transition-opacity flex items-center gap-2">
                  <button
                    onClick={() => session.handleCopy(m.id, m.content)}
                    className="flex items-center gap-1 text-[11px] text-gray-500 hover:text-gray-700 dark:hover:text-gray-300 px-1.5 py-0.5 rounded"
                    title="Copy text"
                  >
                    {session.copiedId === m.id
                      ? <><Check size={11} className="text-green-400" /><span className="text-green-400">Copied</span></>
                      : <><Copy size={11} /><span>Copy</span></>}
                  </button>
                  {m.role === "assistant" && (
                    <button
                      onClick={() => session.handleExport(m.id, m.content)}
                      className="flex items-center gap-1 text-[11px] text-gray-500 hover:text-gray-700 dark:hover:text-gray-300 px-1.5 py-0.5 rounded"
                      title="Export as Markdown (open in editor and print to PDF)"
                    >
                      <Download size={11} /><span>Export</span>
                    </button>
                  )}
                </div>
              )}
            </div>
          ))}
          <div ref={bottomRef} />
        </div>

        {/* Input */}
        <form onSubmit={session.handleSend} className="px-6 py-4 border-t border-gray-200 dark:border-gray-800 flex gap-3 items-end">
          <textarea
            ref={textareaRef}
            value={session.input}
            onChange={(e) => session.setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                session.handleSend(e as unknown as React.FormEvent);
              }
            }}
            placeholder="Ask about your network, attack paths, or remediations… (Enter to send, Shift+Enter for new line)"
            rows={2}
            disabled={session.streaming}
            className="flex-1 px-4 py-2.5 rounded-xl border border-gray-300 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-gray-900 dark:text-white placeholder-gray-600 focus:outline-none focus:border-blue-600 text-sm resize-none disabled:opacity-50"
          />
          <button
            type="submit"
            disabled={!session.input.trim() || session.streaming}
            className="px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium transition-colors disabled:opacity-50 flex items-center gap-2 flex-shrink-0"
          >
            <Send size={14} />
            {session.streaming ? "Thinking…" : "Send"}
          </button>
        </form>
      </div>
    </div>
  );
}
