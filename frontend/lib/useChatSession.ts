"use client";
import { useState, useEffect, useRef } from "react";
import { api, type ChatConversation, type ChatMessage } from "@/lib/api";

export type Hypothesis = {
  text: string;
  likelihood: string;
  tier?: "inferred" | "general_technique";
};

export type EvidenceStage = {
  label: string;
  facts: { source: string; text: string }[];
  hypotheses: Hypothesis[];
  invalidators?: string[];
  confidence?: number;
};

// Shared stateful logic behind every chat surface (docked panel, full page).
// Kept as a hook rather than duplicated per-surface so conversations/streaming
// behave identically wherever they're rendered.
//
// textareaRef is owned by the caller (not created here) since the <textarea>
// it points to is rendered in the caller's own JSX — this hook only needs it
// to refocus the input after a send completes.
export function useChatSession(textareaRef: React.RefObject<HTMLTextAreaElement | null>) {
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

  function startNewConversation() {
    setActiveId(null);
    setMessages([]);
  }

  return {
    conversations, activeId, setActiveId, messages, input, setInput,
    streaming, loadingConvos, loadingMessages,
    evidenceMap, evidenceLoading, evidenceOpen, setEvidenceOpen,
    copiedId,
    handleCopy, handleExport, handleSend, handleDelete, startNewConversation,
  };
}
