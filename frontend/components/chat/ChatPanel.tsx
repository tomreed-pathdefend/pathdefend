"use client";
import { useEffect, useRef, useState } from "react";
import {
  MessageSquare, Send, Plus, X, History, Trash2,
  ChevronDown, ChevronRight, Copy, Check, Download, Maximize2, Minimize2,
} from "lucide-react";
import { useChatSession } from "@/lib/useChatSession";
import EvidencePanel from "@/components/chat/EvidencePanel";

const MIN_WIDTH = 340;
// Drag is capped relative to viewport width, not a fixed pixel value, so it
// scales sensibly on both a laptop and a wide external monitor.
const MAX_WIDTH_RATIO = 0.8;
const EXPANDED_WIDTH_RATIO = 0.5;

export default function ChatPanel({
  isOpen,
  onToggle,
  width,
  onWidthChange,
  defaultWidth,
}: {
  isOpen: boolean;
  onToggle: () => void;
  width: number;
  onWidthChange: (width: number) => void;
  defaultWidth: number;
}) {
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const session = useChatSession(textareaRef);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [isExpanded, setIsExpanded] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  const draggingRef = useRef(false);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [session.messages]);

  // Drag-to-resize — the handle is a thin strip on the panel's left edge.
  // Width is measured from the viewport's right edge since the panel is
  // docked there, so dragging left grows it.
  useEffect(() => {
    function onMouseMove(e: MouseEvent) {
      if (!draggingRef.current) return;
      const maxWidth = window.innerWidth * MAX_WIDTH_RATIO;
      const next = Math.min(maxWidth, Math.max(MIN_WIDTH, window.innerWidth - e.clientX));
      onWidthChange(next);
      setIsExpanded(false);
    }
    function onMouseUp() {
      draggingRef.current = false;
      document.body.style.cursor = "";
      document.body.style.userSelect = "";
    }
    window.addEventListener("mousemove", onMouseMove);
    window.addEventListener("mouseup", onMouseUp);
    return () => {
      window.removeEventListener("mousemove", onMouseMove);
      window.removeEventListener("mouseup", onMouseUp);
    };
  }, [onWidthChange]);

  function startDrag() {
    draggingRef.current = true;
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
  }

  // Expand grows the panel to half the screen; collapse snaps it back to
  // the original docked width. A manual drag (above) counts as neither.
  function toggleExpanded() {
    if (isExpanded) {
      onWidthChange(defaultWidth);
      setIsExpanded(false);
    } else {
      onWidthChange(Math.round(window.innerWidth * EXPANDED_WIDTH_RATIO));
      setIsExpanded(true);
    }
  }

  if (!isOpen) {
    return (
      <button
        onClick={onToggle}
        title="Open PathDefend AI"
        className="fixed bottom-6 right-6 z-40 w-12 h-12 rounded-full bg-blue-600 hover:bg-blue-500 text-white shadow-lg flex items-center justify-center transition-colors"
      >
        <MessageSquare size={20} />
      </button>
    );
  }

  return (
    <aside
      className="fixed top-0 right-0 h-screen z-40 flex shadow-2xl border-l border-gray-200 dark:border-gray-800"
      style={{ width, background: "var(--surface)" }}
    >
      {/* Drag handle */}
      <div
        onMouseDown={startDrag}
        className="w-1.5 flex-shrink-0 cursor-col-resize hover:bg-blue-600/40 transition-colors"
        title="Drag to resize"
      />

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Header */}
        <div className="px-4 py-3 border-b border-gray-200 dark:border-gray-800 flex items-center gap-2">
          <MessageSquare size={15} className="text-blue-400 flex-shrink-0" />
          <span className="font-semibold text-gray-900 dark:text-white text-sm truncate flex-1">
            {session.activeId
              ? (session.conversations.find((c) => c.id === session.activeId)?.title ?? "Conversation")
              : "PathDefend AI"}
          </span>

          <div className="relative">
            <button
              onClick={() => setHistoryOpen((v) => !v)}
              className="p-1.5 rounded-lg text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
              title="Conversation history"
            >
              <History size={15} />
            </button>
            {historyOpen && (
              <div className="absolute right-0 mt-1 w-64 max-h-80 overflow-y-auto rounded-lg border border-gray-200 dark:border-gray-800 shadow-xl z-50 p-1.5"
                style={{ background: "var(--surface)" }}>
                {session.loadingConvos ? (
                  <p className="text-xs text-gray-500 text-center py-4">Loading...</p>
                ) : session.conversations.length === 0 ? (
                  <p className="text-xs text-gray-500 text-center py-4">No conversations yet.</p>
                ) : (
                  session.conversations.map((c) => (
                    <div
                      key={c.id}
                      onClick={() => { session.setActiveId(c.id); setHistoryOpen(false); }}
                      className={`group flex items-center justify-between px-2.5 py-1.5 rounded-lg cursor-pointer text-xs transition-colors ${
                        session.activeId === c.id
                          ? "bg-blue-600/20 text-blue-400 border border-blue-600/30"
                          : "text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800"
                      }`}
                    >
                      <span className="truncate flex-1 mr-1">{c.title}</span>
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
            )}
          </div>

          <button
            onClick={session.startNewConversation}
            className="p-1.5 rounded-lg text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
            title="New conversation"
          >
            <Plus size={15} />
          </button>
          <button
            onClick={toggleExpanded}
            className="p-1.5 rounded-lg text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
            title={isExpanded ? "Collapse" : "Expand"}
          >
            {isExpanded ? <Minimize2 size={15} /> : <Maximize2 size={15} />}
          </button>
          <button
            onClick={onToggle}
            className="p-1.5 rounded-lg text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
            title="Close"
          >
            <X size={15} />
          </button>
        </div>

        {/* Messages */}
        <div className="flex-1 overflow-y-auto px-4 py-4 space-y-3">
          {!session.activeId && session.messages.length === 0 && !session.streaming && (
            <div className="flex flex-col items-center justify-center h-full text-center gap-3">
              <MessageSquare size={32} className="text-gray-700" />
              <div>
                <p className="text-gray-700 dark:text-gray-300 text-sm font-medium">Ask PathDefend AI anything</p>
                <p className="text-gray-500 dark:text-gray-600 text-xs mt-1">About your attack surface, scan results, or remediations.</p>
              </div>
              <div className="mt-2 space-y-2 text-left w-full">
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
                className={`max-w-[88%] rounded-2xl px-3.5 py-2.5 text-sm whitespace-pre-wrap leading-relaxed ${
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

                {m.role === "assistant" && m.content && (session.evidenceLoading[m.id] || m.id in session.evidenceMap) && (
                  <div className="mt-3 pt-2 border-t border-gray-300 dark:border-gray-700">
                    {session.evidenceLoading[m.id] ? (
                      <span className="text-xs text-gray-500 animate-pulse">Analyzing evidence…</span>
                    ) : (
                      <button
                        onClick={() => session.setEvidenceOpen((prev) => ({ ...prev, [m.id]: !prev[m.id] }))}
                        className="flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300 transition-colors"
                      >
                        {session.evidenceOpen[m.id] ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                        Why do you believe this?
                      </button>
                    )}
                    {session.evidenceOpen[m.id] && session.evidenceMap[m.id] && (
                      <EvidencePanel stages={session.evidenceMap[m.id]} />
                    )}
                  </div>
                )}
              </div>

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
        <form onSubmit={session.handleSend} className="px-3 py-3 border-t border-gray-200 dark:border-gray-800 flex gap-2 items-end">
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
            placeholder="Ask a question… (Enter to send)"
            rows={2}
            disabled={session.streaming}
            className="flex-1 px-3 py-2 rounded-xl border border-gray-300 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-gray-900 dark:text-white placeholder-gray-600 focus:outline-none focus:border-blue-600 text-sm resize-none disabled:opacity-50"
          />
          <button
            type="submit"
            disabled={!session.input.trim() || session.streaming}
            className="px-3 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium transition-colors disabled:opacity-50 flex items-center justify-center flex-shrink-0"
          >
            <Send size={14} />
          </button>
        </form>
      </div>
    </aside>
  );
}
