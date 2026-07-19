"use client";
import { useState, useEffect, useRef } from "react";
import { Trash2, Send, Plus, MessageSquare, ChevronDown, ChevronRight, Copy, Check, Download } from "lucide-react";
import { api, type ChatConversation, type ChatMessage } from "@/lib/api";

type Hypothesis = {
  text: string;
  likelihood: string;
  tier?: "inferred" | "general_technique";
};

type EvidenceStage = {
  label: string;
  facts: { source: string; text: string }[];
  hypotheses: Hypothesis[];
  invalidators?: string[];
  confidence?: number;
};

const LIKELIHOOD_COLOR: Record<string, string> = {
  High: "text-red-400",
  Medium: "text-yellow-400",
  Low: "text-green-400",
};

function EvidencePanel({ stages }: { stages: EvidenceStage[] }) {
  return (
    <div className="mt-3 space-y-3">
      {stages.map((stage, i) => {
        const facts    = stage.facts ?? [];
        const hyps     = stage.hypotheses ?? [];
        const inferred = hyps.filter(h => (h.tier ?? "inferred") === "inferred");
        const general  = hyps.filter(h => h.tier === "general_technique");
        return (
          <div key={i} className="rounded-lg border border-gray-300 dark:border-gray-700 bg-gray-900/60 p-3">
            <div className="flex items-start justify-between gap-3 mb-3">
              <span className="text-xs font-semibold text-gray-700 dark:text-gray-300 leading-tight">{stage.label}</span>
              {stage.confidence !== undefined && (
                <span className="text-xs text-gray-500 tabular-nums flex-shrink-0">{stage.confidence}% confidence</span>
              )}
            </div>

            {facts.length > 0 && (
              <div className="mb-2.5">
                <p className="text-[10px] uppercase tracking-wider text-green-500 font-semibold mb-1">✅ Observed</p>
                <ul className="space-y-0.5">
                  {facts.map((f, j) => (
                    <li key={j} className="flex gap-1.5 text-xs text-gray-500 dark:text-gray-400">
                      <span className="text-green-500 flex-shrink-0">✓</span>
                      <span><span className="text-gray-500 mr-1">[{f.source}]</span>{f.text}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {inferred.length > 0 && (
              <div className="mb-2.5">
                <p className="text-[10px] uppercase tracking-wider text-yellow-500 font-semibold mb-1">🟨 Inferred</p>
                <ul className="space-y-0.5">
                  {inferred.map((h, j) => (
                    <li key={j} className="flex gap-1.5 text-xs text-gray-500 dark:text-gray-400">
                      <span className="text-yellow-500 flex-shrink-0">⚬</span>
                      <span>
                        {h.text}
                        <span className={`ml-1.5 font-medium ${LIKELIHOOD_COLOR[h.likelihood] ?? "text-gray-500"}`}>[{h.likelihood}]</span>
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {general.length > 0 && (
              <div className="mb-2.5">
                <p className="text-[10px] uppercase tracking-wider text-gray-500 font-semibold mb-1">⚪ General Technique</p>
                <ul className="space-y-0.5">
                  {general.map((h, j) => (
                    <li key={j} className="flex gap-1.5 text-xs text-gray-500 italic">
                      <span className="flex-shrink-0">⚬</span>
                      <span>
                        {h.text}
                        <span className={`ml-1.5 not-italic font-medium ${LIKELIHOOD_COLOR[h.likelihood] ?? "text-gray-500"}`}>[{h.likelihood}]</span>
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {(stage.invalidators?.length ?? 0) > 0 && (
              <div>
                <p className="text-[10px] uppercase tracking-wider text-red-500/70 font-semibold mb-1">What Could Change This Conclusion</p>
                <ul className="space-y-0.5">
                  {stage.invalidators!.map((inv, j) => (
                    <li key={j} className="flex gap-1.5 text-xs text-gray-500">
                      <span className="text-red-500/60 flex-shrink-0">✕</span>
                      <span>{inv}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}

export default function ChatbotPage() {
  const [conversations, setConversations] = useState<ChatConversation[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState("");
  const [streaming, setStreaming] = useState(false);
  const [loadingConvos, setLoadingConvos] = useState(true);
  const [loadingMessages, setLoadingMessages] = useState(false);
  const [evidenceMap, setEvidenceMap] = useState<Record<string, EvidenceStage[]>>({});
  const [evidenceLoading, setEvidenceLoading] = useState<Record<string, boolean>>({});
  const [evidenceOpen, setEvidenceOpen] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const bottomRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  // When a new conversation is created mid-stream, setActiveId triggers the
  // messages useEffect which would overwrite the in-progress streaming state.
  // This ref skips that one reload.
  const skipNextMsgLoad = useRef(false);

  useEffect(() => {
    api.listConversations()
      .then(setConversations)
      .catch(() => {})
      .finally(() => setLoadingConvos(false));
  }, []);

  useEffect(() => {
    if (!activeId) { setMessages([]); return; }
    if (skipNextMsgLoad.current) { skipNextMsgLoad.current = false; return; }
    setLoadingMessages(true);
    api.getMessages(activeId)
      .then(setMessages)
      .catch(() => {})
      .finally(() => setLoadingMessages(false));
  }, [activeId]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  function handleCopy(id: string, content: string) {
    navigator.clipboard.writeText(content).then(() => {
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 2000);
    });
  }

  function handleExport(msgId: string, content: string) {
    const stages = evidenceMap[msgId];
    const title = conversations.find(c => c.id === activeId)?.title ?? "PathDefend Report";
    const date = new Date().toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric" });

    const stagesHtml = (stages ?? []).map(stage => {
      const facts     = stage.facts ?? [];
      const hyps      = stage.hypotheses ?? [];
      const inferred  = hyps.filter(h => (h.tier ?? "inferred") === "inferred");
      const general   = hyps.filter(h => h.tier === "general_technique");
      const invs      = stage.invalidators ?? [];
      return `
        <div class="stage">
          <div class="stage-header">
            <span class="stage-label">${stage.label}</span>
            ${stage.confidence !== undefined ? `<span class="confidence">${stage.confidence}% confidence</span>` : ""}
          </div>
          ${facts.length ? `
            <div class="section">
              <div class="section-title observed">✅ Observed</div>
              <ul>${facts.map(f => `<li><span class="source">[${f.source}]</span> ${f.text}</li>`).join("")}</ul>
            </div>` : ""}
          ${inferred.length ? `
            <div class="section">
              <div class="section-title hyp">🟨 Inferred</div>
              <ul>${inferred.map(h => `<li>${h.text} <span class="likelihood likelihood-${h.likelihood.toLowerCase()}">[${h.likelihood}]</span></li>`).join("")}</ul>
            </div>` : ""}
          ${general.length ? `
            <div class="section">
              <div class="section-title gen">⚪ General Technique</div>
              <ul class="general">${general.map(h => `<li><em>${h.text}</em> <span class="likelihood likelihood-${h.likelihood.toLowerCase()}">[${h.likelihood}]</span></li>`).join("")}</ul>
            </div>` : ""}
          ${invs.length ? `
            <div class="section">
              <div class="section-title inv">✕ What Could Change This Conclusion</div>
              <ul>${invs.map(inv => `<li>${inv}</li>`).join("")}</ul>
            </div>` : ""}
        </div>`;
    }).join("");

    const safeContent = content
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/\n/g, "<br>");

    const html = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>${title} — PathDefend</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: Georgia, "Times New Roman", serif; color: #1a1a2e; background: #fff; padding: 48px; max-width: 780px; margin: 0 auto; font-size: 14px; line-height: 1.65; }
  .header { border-bottom: 3px solid #1e3a5f; padding-bottom: 16px; margin-bottom: 28px; }
  .brand { font-size: 11px; font-weight: bold; letter-spacing: 2px; text-transform: uppercase; color: #4a7fb5; margin-bottom: 6px; }
  h1 { font-size: 20px; color: #1e3a5f; font-weight: bold; line-height: 1.3; }
  .meta { font-size: 11px; color: #888; margin-top: 6px; }
  .narrative { margin-bottom: 36px; color: #2c2c2c; }
  .evidence-heading { font-size: 13px; font-weight: bold; text-transform: uppercase; letter-spacing: 1px; color: #1e3a5f; border-bottom: 1px solid #dde3ea; padding-bottom: 8px; margin-bottom: 16px; }
  .stage { border: 1px solid #dde3ea; border-radius: 6px; padding: 16px; margin-bottom: 14px; background: #fafbfc; }
  .stage-header { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 12px; }
  .stage-label { font-weight: bold; font-size: 13px; color: #1e3a5f; }
  .confidence { font-size: 11px; color: #888; }
  .section { margin-bottom: 10px; }
  .section-title { font-size: 10px; font-weight: bold; text-transform: uppercase; letter-spacing: 0.8px; margin-bottom: 5px; }
  .observed { color: #15803d; }
  .hyp { color: #a16207; }
  .gen { color: #6b7280; }
  .inv { color: #b91c1c; }
  ul { padding-left: 18px; }
  li { font-size: 13px; margin-bottom: 3px; color: #333; }
  .source { color: #888; font-size: 12px; }
  .likelihood { font-weight: bold; font-size: 11px; }
  .likelihood-high { color: #b91c1c; }
  .likelihood-medium { color: #a16207; }
  .likelihood-low { color: #15803d; }
  .footer { margin-top: 40px; padding-top: 12px; border-top: 1px solid #dde3ea; font-size: 10px; color: #aaa; text-align: center; }
  @media print {
    body { padding: 0; }
    .stage { break-inside: avoid; }
  }
</style>
</head>
<body>
  <div class="header">
    <div class="brand">PathDefend AI — Security Analysis Report</div>
    <h1>${title}</h1>
    <div class="meta">Generated ${date}</div>
  </div>
  <div class="narrative">${safeContent}</div>
  ${stagesHtml ? `<div class="evidence-heading">Evidence Analysis</div>${stagesHtml}` : ""}
  <div class="footer">PathDefend — Attack Path Intelligence &nbsp;|&nbsp; Confidential</div>
</body>
</html>`;

    const win = window.open("", "_blank");
    if (win) {
      win.document.write(html);
      win.document.close();
      setTimeout(() => win.print(), 400);
    }
  }

  async function handleSend(e: React.FormEvent) {
    e.preventDefault();
    if (!input.trim() || streaming) return;

    const userContent = input.trim();
    setInput("");
    setStreaming(true);

    const tempUserId = crypto.randomUUID();
    const tempAssistantId = crypto.randomUUID();
    const targetId = activeId ?? "new";

    setMessages((prev) => [
      ...prev,
      { id: tempUserId, conversation_id: targetId, role: "user", content: userContent, user_sub: null, user_email: null, created_at: new Date().toISOString() },
      { id: tempAssistantId, conversation_id: targetId, role: "assistant", content: "", user_sub: null, user_email: null, created_at: new Date().toISOString() },
    ]);

    try {
      const response = await api.sendMessage(targetId, userContent);
      if (!response.ok) throw new Error(`API error ${response.status}`);
      if (!response.body) throw new Error("No response body");

      const reader = response.body.getReader();
      const decoder = new TextDecoder();

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        const lines = decoder.decode(value, { stream: true }).split("\n");
        for (const line of lines) {
          if (!line.startsWith("data: ")) continue;
          let event: { type: string; id?: string; text?: string; stages?: EvidenceStage[] };
          try { event = JSON.parse(line.slice(6)); } catch { continue; }

          if (event.type === "conversation_id" && event.id && targetId === "new") {
            const newId = event.id;
            skipNextMsgLoad.current = true;  // don't reload messages — we're streaming
            setActiveId(newId);
            const newConvo: ChatConversation = {
              id: newId,
              title: userContent.slice(0, 50),
              created_at: new Date().toISOString(),
              updated_at: new Date().toISOString(),
            };
            setConversations((prev) => [newConvo, ...prev]);
            setMessages((prev) => prev.map((m) => ({ ...m, conversation_id: newId })));
          } else if (event.type === "text" && event.text != null) {
            setMessages((prev) =>
              prev.map((m) =>
                m.id === tempAssistantId ? { ...m, content: m.content + event.text } : m
              )
            );
          } else if (event.type === "evidence_thinking") {
            setEvidenceLoading((prev) => ({ ...prev, [tempAssistantId]: true }));
          } else if (event.type === "evidence" && event.stages) {
            setEvidenceMap((prev) => ({ ...prev, [tempAssistantId]: event.stages! }));
            setEvidenceLoading((prev) => ({ ...prev, [tempAssistantId]: false }));
          }
        }
      }
    } catch {
      setMessages((prev) => prev.filter((m) => m.id !== tempAssistantId));
    } finally {
      setStreaming(false);
      textareaRef.current?.focus();
    }
  }

  async function handleDelete(id: string, e: React.MouseEvent) {
    e.stopPropagation();
    await api.deleteConversation(id).catch(() => {});
    setConversations((prev) => prev.filter((c) => c.id !== id));
    if (activeId === id) { setActiveId(null); setMessages([]); }
  }

  return (
    <div className="flex h-[calc(100vh-6rem)] border border-gray-200 dark:border-gray-800 rounded-xl overflow-hidden" style={{ background: "var(--surface)" }}>

      {/* Conversation sidebar */}
      <aside className="w-60 flex-shrink-0 border-r border-gray-200 dark:border-gray-800 flex flex-col">
        <div className="px-4 py-4 border-b border-gray-200 dark:border-gray-800 flex items-center justify-between">
          <span className="font-semibold text-gray-900 dark:text-white text-sm">Conversations</span>
          <button
            onClick={() => { setActiveId(null); setMessages([]); }}
            className="p-1.5 rounded-lg text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800 transition-colors"
            title="New conversation"
          >
            <Plus size={14} />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-2 space-y-0.5">
          {loadingConvos ? (
            <p className="text-xs text-gray-500 text-center py-6">Loading...</p>
          ) : conversations.length === 0 ? (
            <p className="text-xs text-gray-500 text-center py-6">No conversations yet.</p>
          ) : (
            conversations.map((c) => (
              <div
                key={c.id}
                onClick={() => setActiveId(c.id)}
                className={`group flex items-center justify-between px-3 py-2 rounded-lg cursor-pointer text-sm transition-colors ${
                  activeId === c.id
                    ? "bg-blue-600/20 text-blue-400 border border-blue-600/30"
                    : "text-gray-500 dark:text-gray-400 hover:text-gray-900 dark:hover:text-white hover:bg-gray-100 dark:hover:bg-gray-800"
                }`}
              >
                <span className="truncate flex-1 mr-1 text-xs">{c.title}</span>
                <button
                  onClick={(e) => handleDelete(c.id, e)}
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
            {activeId ? (conversations.find((c) => c.id === activeId)?.title ?? "Conversation") : "PathDefend AI"}
          </span>
        </div>

        {/* Messages */}
        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-4">
          {!activeId && messages.length === 0 && !streaming && (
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
                    onClick={() => { setInput(q); textareaRef.current?.focus(); }}
                    className="block w-full text-left text-xs text-gray-500 hover:text-gray-700 dark:hover:text-gray-300 border border-gray-200 dark:border-gray-800 hover:border-gray-700 rounded-lg px-3 py-2 transition-colors"
                  >
                    {q}
                  </button>
                ))}
              </div>
            </div>
          )}

          {loadingMessages && (
            <p className="text-xs text-gray-500 text-center">Loading...</p>
          )}

          {messages.map((m) => (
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
                {m.role === "assistant" && m.content && (evidenceLoading[m.id] || m.id in evidenceMap) && (
                  <div className="mt-3 pt-2 border-t border-gray-300 dark:border-gray-700">
                    {evidenceLoading[m.id] ? (
                      <span className="text-xs text-gray-500 animate-pulse">
                        Analyzing evidence…
                      </span>
                    ) : (
                      <button
                        onClick={() =>
                          setEvidenceOpen((prev) => ({ ...prev, [m.id]: !prev[m.id] }))
                        }
                        className="flex items-center gap-1 text-xs text-blue-400 hover:text-blue-300 transition-colors"
                      >
                        {evidenceOpen[m.id]
                          ? <ChevronDown size={12} />
                          : <ChevronRight size={12} />}
                        Why do you believe this?
                      </button>
                    )}
                    {evidenceOpen[m.id] && evidenceMap[m.id] && (
                      <EvidencePanel stages={evidenceMap[m.id]} />
                    )}
                  </div>
                )}
              </div>

              {/* Action buttons — appear on hover below the bubble */}
              {m.content && (
                <div className="mt-1 opacity-0 group-hover:opacity-100 transition-opacity flex items-center gap-2">
                  <button
                    onClick={() => handleCopy(m.id, m.content)}
                    className="flex items-center gap-1 text-[11px] text-gray-500 hover:text-gray-700 dark:hover:text-gray-300 px-1.5 py-0.5 rounded"
                    title="Copy text"
                  >
                    {copiedId === m.id
                      ? <><Check size={11} className="text-green-400" /><span className="text-green-400">Copied</span></>
                      : <><Copy size={11} /><span>Copy</span></>}
                  </button>
                  {m.role === "assistant" && (
                    <button
                      onClick={() => handleExport(m.id, m.content)}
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
        <form onSubmit={handleSend} className="px-6 py-4 border-t border-gray-200 dark:border-gray-800 flex gap-3 items-end">
          <textarea
            ref={textareaRef}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                handleSend(e as unknown as React.FormEvent);
              }
            }}
            placeholder="Ask about your network, attack paths, or remediations… (Enter to send, Shift+Enter for new line)"
            rows={2}
            disabled={streaming}
            className="flex-1 px-4 py-2.5 rounded-xl border border-gray-300 dark:border-gray-700 bg-gray-50 dark:bg-gray-900 text-gray-900 dark:text-white placeholder-gray-600 focus:outline-none focus:border-blue-600 text-sm resize-none disabled:opacity-50"
          />
          <button
            type="submit"
            disabled={!input.trim() || streaming}
            className="px-4 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium transition-colors disabled:opacity-50 flex items-center gap-2 flex-shrink-0"
          >
            <Send size={14} />
            {streaming ? "Thinking…" : "Send"}
          </button>
        </form>
      </div>
    </div>
  );
}
