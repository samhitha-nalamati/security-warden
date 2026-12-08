import React, { useState } from 'react';
import { Bot, Minimize2, Send, Sparkles, X } from 'lucide-react';
import { api, extractErrorMessage } from '../services/api';

interface Message {
  role: 'user' | 'assistant';
  content: string;
  source?: string;
}

const SUGGESTED_PROMPTS = [
  'How many threats have been detected?',
  'Which IP addresses are currently blocked?',
  'What is the most recent critical threat?',
  'What is the difference between Approve and Postpone?',
];

export function ChatbotWidget() {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [messages, setMessages] = useState<Message[]>([
    {
      role: 'assistant',
      content:
        'Hello, I am Warden AI. I query live SOC database telemetry to explain detections, MITRE mappings, blocked IPs, and governance workflows. I am strictly advisory and never execute firewall changes.',
    },
  ]);

  const sendMessage = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed || sending) return;

    const nextMessages: Message[] = [...messages, { role: 'user', content: trimmed }];
    setMessages(nextMessages);
    setInput('');
    setSending(true);

    try {
      const res = await api.post<{ reply: string; ai_source: string }>('/chat', {
        message: trimmed,
        history: nextMessages.slice(-6).map((m) => ({ role: m.role, content: m.content })),
      });
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', content: res.data.reply, source: res.data.ai_source },
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        {
          role: 'assistant',
          content: `Unable to retrieve live telemetry: ${extractErrorMessage(err)}`,
        },
      ]);
    } finally {
      setSending(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void sendMessage(input);
  };

  return (
    <div className="fixed bottom-5 right-5 z-40">
      {!open ? (
        <button
          type="button"
          onClick={() => setOpen(true)}
          className="flex items-center gap-2.5 px-4 py-3 rounded-full bg-cyan-600 hover:bg-cyan-500 text-white font-semibold text-sm shadow-xl shadow-cyan-900/30 transition-all hover:scale-[1.02]"
        >
          <Sparkles className="w-4 h-4" />
          <span>Ask Warden AI</span>
        </button>
      ) : (
        <div className="w-[360px] sm:w-[400px] max-w-[calc(100vw-2rem)] h-[520px] max-h-[80vh] rounded-2xl border border-slate-200 dark:border-[#1E293B] bg-white dark:bg-[#111827] shadow-2xl flex flex-col overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-[#1E293B] flex items-center justify-between bg-slate-50 dark:bg-[#0B1120]">
            <div className="flex items-center gap-2.5">
              <div className="p-1.5 rounded-lg bg-cyan-500/15 text-cyan-500">
                <Bot className="w-4 h-4" />
              </div>
              <div>
                <p className="text-sm font-bold text-slate-900 dark:text-white">
                  Ask Warden AI
                </p>
                <p className="text-[11px] text-emerald-500 font-medium">
                  Live DB Telemetry • Advisory Only
                </p>
              </div>
            </div>
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setOpen(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                aria-label="Minimize chat"
              >
                <Minimize2 className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => setOpen(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                aria-label="Close chat"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
            {messages.map((msg, idx) => (
              <div
                key={idx}
                className={`flex flex-col ${msg.role === 'user' ? 'items-end' : 'items-start'}`}
              >
                <div
                  className={`max-w-[88%] rounded-2xl px-3.5 py-2.5 text-xs leading-relaxed whitespace-pre-wrap ${
                    msg.role === 'user'
                      ? 'bg-cyan-600 text-white rounded-br-sm'
                      : 'bg-slate-100 dark:bg-[#0B1120] border border-slate-200 dark:border-[#1E293B] text-slate-800 dark:text-slate-200 rounded-bl-sm'
                  }`}
                >
                  {msg.content}
                </div>
                {msg.source && (
                  <span className="text-[10px] text-slate-400 mt-1 px-1">
                    Source: {msg.source}
                  </span>
                )}
              </div>
            ))}
            {sending && (
              <div className="text-xs text-slate-400 flex items-center gap-2 px-1">
                <span className="w-2 h-2 rounded-full bg-cyan-500 animate-ping" />
                Querying live SOC context...
              </div>
            )}
          </div>

          <div className="px-3 py-2 border-t border-slate-200 dark:border-[#1E293B] flex gap-1.5 overflow-x-auto">
            {SUGGESTED_PROMPTS.map((q) => (
              <button
                key={q}
                type="button"
                onClick={() => void sendMessage(q)}
                className="shrink-0 text-[11px] px-2.5 py-1 rounded-full border border-slate-200 dark:border-[#1E293B] hover:border-cyan-500/50 text-slate-600 dark:text-slate-300"
              >
                {q}
              </button>
            ))}
          </div>

          <form
            onSubmit={handleSubmit}
            className="p-3 border-t border-slate-200 dark:border-[#1E293B] flex items-center gap-2"
          >
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask about threats, IPs, MITRE..."
              className="flex-1 px-3 py-2 rounded-xl border border-slate-200 dark:border-[#1E293B] bg-slate-50 dark:bg-[#0B1120] text-xs focus:outline-none focus:ring-2 focus:ring-cyan-500"
            />
            <button
              type="submit"
              disabled={sending || !input.trim()}
              className="p-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white disabled:opacity-50"
              aria-label="Send message"
            >
              <Send className="w-4 h-4" />
            </button>
          </form>
        </div>
      )}
    </div>
  );
}
