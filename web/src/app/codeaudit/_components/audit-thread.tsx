"use client";

import * as React from "react";

import { ArrowUpIcon, ChevronDownIcon, Code2, Loader2Icon, PaperclipIcon, Square, XIcon, ZapIcon } from "lucide-react";
import { toast } from "sonner";

import { Transcript } from "@/components/transcript";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { ScrollArea } from "@/components/ui/scroll-area";
import { api } from "@/lib/api";
import { shouldSubmitOnKey } from "@/lib/chat-send-mode";
import type { Activity, ChatAttachment, Conversation, LLMProfile } from "@/lib/types";
import { cn } from "@/lib/utils";

const HISTORY_PAGE = 200;

function fmtBytes(n: number): string {
  if (n >= 1 << 20) return `${(n / (1 << 20)).toFixed(1)} MB`;
  if (n >= 1 << 10) return `${(n / (1 << 10)).toFixed(1)} KB`;
  return `${n} B`;
}

function fmtTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(n >= 10_000_000 ? 0 : 1)}M`;
  if (n >= 1000) return `${(n / 1000).toFixed(n >= 10000 ? 0 : 1)}k`;
  return String(n);
}

function Composer({
  value,
  onChange,
  onSend,
  disabled,
  placeholder,
  attachments,
  onPickFiles,
  onRemoveAttachment,
  uploading,
  running,
  onStop,
  stopDisabled,
}: {
  value: string;
  onChange: (v: string) => void;
  onSend: () => void;
  disabled: boolean;
  placeholder: string;
  attachments?: ChatAttachment[];
  onPickFiles?: (files: File[]) => void;
  onRemoveAttachment?: (path: string) => void;
  uploading?: boolean;
  running?: boolean;
  onStop?: () => void;
  stopDisabled?: boolean;
}) {
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const atts = attachments ?? [];
  function onKeyDown(e: React.KeyboardEvent<HTMLTextAreaElement>) {
    if (!shouldSubmitOnKey(e)) return;
    e.preventDefault();
    onSend();
  }
  return (
    <div className="border-t p-3">
      {atts.length > 0 && (
        <div className="mb-2 flex flex-wrap gap-1.5">
          {atts.map((a) => (
            <div
              key={a.path}
              className="bg-muted/50 flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs"
              title={a.path}
            >
              <PaperclipIcon className="text-tone-violet size-3 shrink-0" />
              <span className="max-w-[160px] truncate">{a.name}</span>
              <span className="text-muted-foreground">{fmtBytes(a.size)}</span>
              {onRemoveAttachment && (
                <button
                  type="button"
                  className="text-muted-foreground hover:text-foreground ml-0.5"
                  onClick={() => onRemoveAttachment(a.path)}
                  title="移除"
                >
                  <XIcon className="size-3" />
                </button>
              )}
            </div>
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {onPickFiles && (
          <>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                const picked = Array.from(e.target.files ?? []);
                e.target.value = "";
                if (picked.length > 0) onPickFiles(picked);
              }}
            />
            <Button
              size="icon"
              variant="ghost"
              onClick={() => fileInputRef.current?.click()}
              disabled={disabled || uploading}
              title="上传源码或 diff 文件"
            >
              {uploading ? <Loader2Icon className="size-4 animate-spin" /> : <PaperclipIcon className="size-4" />}
            </Button>
          </>
        )}
        <textarea
          className="border-input bg-background focus-visible:ring-ring max-h-40 min-h-10 min-w-0 flex-1 resize-none rounded-md border px-3 py-2 text-sm outline-none focus-visible:ring-1"
          rows={1}
          placeholder={placeholder}
          value={value}
          disabled={disabled}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={onKeyDown}
        />
        {running ? (
          <Button size="icon" variant="destructive" onClick={onStop} disabled={stopDisabled} title="停止本次审计">
            <Square className="size-3.5 fill-current" />
          </Button>
        ) : (
          <Button size="icon" onClick={onSend} disabled={disabled || !value.trim()} title="发送" aria-label="发送">
            <ArrowUpIcon />
          </Button>
        )}
      </div>
    </div>
  );
}

function LLMRow({
  profiles,
  selected,
  onChange,
  disabled,
}: {
  profiles: LLMProfile[];
  selected: number | null;
  onChange: (id: number | null) => void;
  disabled?: boolean;
}) {
  const [open, setOpen] = React.useState(false);
  const activeDefault = profiles.find((p) => p.is_default);
  const current = selected != null ? profiles.find((p) => Number(p.id) === selected) : null;
  const label = current ? current.name : `默认${activeDefault ? `（${activeDefault.name}）` : ""}`;
  return (
    <div className="text-muted-foreground flex min-w-0 shrink-0 items-center gap-1 px-1 pt-0.5 pb-1 text-xs">
      <ZapIcon className="size-3 shrink-0 opacity-60" />
      <span className="min-w-0 truncate" title={label}>
        {label}
      </span>
      <Popover open={open} onOpenChange={disabled ? undefined : setOpen}>
        <PopoverTrigger asChild>
          <button
            type="button"
            disabled={disabled}
            className="text-primary flex shrink-0 items-center gap-0.5 hover:underline disabled:pointer-events-none disabled:opacity-40"
          >
            更换
            <ChevronDownIcon className="size-3" />
          </button>
        </PopoverTrigger>
        <PopoverContent align="start" className="w-64 p-1">
          <p className="text-muted-foreground px-2 py-1 text-[12px] font-medium">选择模型配置</p>
          <button
            type="button"
            onClick={() => {
              onChange(null);
              setOpen(false);
            }}
            className={cn(
              "hover:bg-accent flex w-full flex-col rounded px-2 py-1.5 text-left",
              selected == null && "bg-accent",
            )}
          >
            <span className="text-sm">默认{activeDefault ? `（${activeDefault.name}）` : ""}</span>
            {activeDefault && (
              <span className="text-muted-foreground text-[12px]">
                {activeDefault.format} · {activeDefault.model}
              </span>
            )}
          </button>
          {profiles.map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => {
                onChange(Number(p.id));
                setOpen(false);
              }}
              className={cn(
                "hover:bg-accent flex w-full flex-col rounded px-2 py-1.5 text-left",
                selected === Number(p.id) && "bg-accent",
              )}
            >
              <span className="text-sm">{p.name}</span>
              <span className="text-muted-foreground text-[12px]">
                {p.format} · {p.model}
              </span>
            </button>
          ))}
        </PopoverContent>
      </Popover>
    </div>
  );
}

/**
 * AuditThread 是一个审计任务的对话区：消息时间线 + 输入 + 模型行。
 * 只依赖 conversationId，不引用渗透工作台的任何组件。
 */
export function AuditThread({ conversationId, onConvUpdated }: { conversationId: number; onConvUpdated?: () => void }) {
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [conv, setConv] = React.useState<Conversation | null>(null);
  const [messages, setMessages] = React.useState<Activity[]>([]);
  const [running, setRunning] = React.useState(false);
  const [input, setInput] = React.useState("");
  const [attachments, setAttachments] = React.useState<ChatAttachment[]>([]);
  const [sending, setSending] = React.useState(false);
  const [stopping, setStopping] = React.useState(false);
  const [uploading, setUploading] = React.useState(false);
  const [historyLoaded, setHistoryLoaded] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false);
  const cursorRef = React.useRef(0);
  const earliestRef = React.useRef(0);
  const hasMoreRef = React.useRef(false);
  const loadingMoreRef = React.useRef(false);

  React.useEffect(() => {
    api
      .llmProfiles()
      .then(setProfiles)
      .catch(() => {});
    api
      .conversations()
      .then((list) => setConv(list.find((c) => c.id === conversationId) ?? null))
      .catch(() => {});
  }, [conversationId]);

  const fetchDetail = React.useCallback(
    (seq: number) => api.conversationMsgDetail(conversationId, seq),
    [conversationId],
  );

  React.useEffect(() => {
    cursorRef.current = 0;
    earliestRef.current = 0;
    hasMoreRef.current = false;
    setHasMore(false);
    setMessages([]);
    setHistoryLoaded(false);
    setRunning(false);
    let live = true;
    api
      .conversationHistory(conversationId, 0, HISTORY_PAGE)
      .then((r) => {
        if (!live) return;
        setMessages(r.items);
        cursorRef.current = r.cursor;
        earliestRef.current = r.items[0]?.seq ?? 0;
        hasMoreRef.current = r.hasMore;
        setHasMore(r.hasMore);
        setRunning(r.running);
        setHistoryLoaded(true);
      })
      .catch(() => {
        if (live) setHistoryLoaded(true);
      });
    return () => {
      live = false;
    };
  }, [conversationId]);

  // onConvUpdated 常是父组件内联箭头，引用每次渲染都变；用 ref 持有最新值，
  // 避免 running 轮询 effect 因 prop 引用变化被反复清除重启、多发请求。
  const onConvUpdatedRef = React.useRef(onConvUpdated);
  React.useEffect(() => {
    onConvUpdatedRef.current = onConvUpdated;
  }, [onConvUpdated]);

  React.useEffect(() => {
    if (!running) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      let keepPolling = true;
      try {
        const r = await api.conversationMessages(conversationId, cursorRef.current);
        if (!live) return;
        if (r.items.length) setMessages((prev) => [...prev, ...r.items]);
        cursorRef.current = Math.max(cursorRef.current, r.cursor);
        keepPolling = r.running;
        setRunning(r.running);
        if (!r.running) onConvUpdatedRef.current?.();
      } catch {
        /* transient */
      } finally {
        if (live && keepPolling) timer = setTimeout(() => void tick(), 1000);
      }
    };
    void tick();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [running, conversationId]);

  React.useEffect(() => {
    if (running || !historyLoaded) return;
    let live = true;
    let timer: ReturnType<typeof setInterval> | undefined;
    const start = () => {
      if (timer !== undefined) return;
      timer = setInterval(async () => {
        if (document.hidden) return;
        try {
          const r = await api.conversationMessages(conversationId, cursorRef.current);
          if (!live) return;
          if (r.items.length) setMessages((prev) => [...prev, ...r.items]);
          cursorRef.current = Math.max(cursorRef.current, r.cursor);
        } catch {
          /* transient */
        }
      }, 5000);
    };
    const stop = () => {
      if (timer !== undefined) {
        clearInterval(timer);
        timer = undefined;
      }
    };
    const onVisible = () => {
      if (document.hidden) stop();
      else start();
    };
    start();
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      live = false;
      stop();
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [running, historyLoaded, conversationId]);

  const viewport = React.useCallback(
    () => document.querySelector('[data-slot="scroll-area-viewport"]') as HTMLElement | null,
    [],
  );
  const atBottomRef = React.useRef(true);

  const loadEarlier = React.useCallback(async () => {
    if (loadingMoreRef.current || !hasMoreRef.current) return;
    const vp = viewport();
    if (!vp) return;
    loadingMoreRef.current = true;
    const prevH = vp.scrollHeight;
    const prevTop = vp.scrollTop;
    try {
      const r = await api.conversationHistory(conversationId, earliestRef.current, HISTORY_PAGE);
      if (r.items.length) {
        setMessages((prev) => [...r.items, ...prev]);
        earliestRef.current = r.items[0].seq;
      }
      hasMoreRef.current = r.hasMore;
      setHasMore(r.hasMore);
      requestAnimationFrame(() => {
        const v = viewport();
        if (v) v.scrollTop = prevTop + (v.scrollHeight - prevH);
      });
    } catch {
      /* transient */
    } finally {
      loadingMoreRef.current = false;
    }
  }, [conversationId, viewport]);

  React.useEffect(() => {
    const vp = viewport();
    if (!vp) return;
    const onScroll = () => {
      atBottomRef.current = vp.scrollTop + vp.clientHeight >= vp.scrollHeight - 60;
      if (vp.scrollTop <= 80) void loadEarlier();
    };
    vp.addEventListener("scroll", onScroll, { passive: true });
    return () => vp.removeEventListener("scroll", onScroll);
  }, [viewport, loadEarlier]);

  React.useLayoutEffect(() => {
    const vp = viewport();
    if (vp) {
      vp.scrollTop = vp.scrollHeight;
      atBottomRef.current = true;
    }
  }, [viewport]);

  React.useLayoutEffect(() => {
    if (!atBottomRef.current) return;
    const vp = viewport();
    if (vp) vp.scrollTop = vp.scrollHeight;
  }, [viewport]);

  const tokenTotal = React.useMemo(() => {
    let i = 0,
      o = 0,
      cr = 0,
      li = 0,
      lo = 0,
      lcr = 0,
      turns = 0;
    for (const a of messages) {
      if (a.kind === "result") {
        i += a.input_tokens ?? 0;
        o += a.output_tokens ?? 0;
        cr += a.cache_read_tokens ?? 0;
        li = lo = lcr = 0;
      } else if (a.kind === "usage") {
        turns += 1;
        li = a.input_tokens ?? 0;
        lo = a.output_tokens ?? 0;
        lcr = a.cache_read_tokens ?? 0;
      }
    }
    const I = i + li,
      O = o + lo,
      CR = cr + lcr;
    return { i: I, o: O, cr: CR, turns, any: I + O + CR > 0 };
  }, [messages]);

  async function pickFiles(files: File[]) {
    if (files.length === 0) return;
    setUploading(true);
    try {
      const r = await api.chatUpload("session", `conv-${conversationId}`, files);
      setAttachments((prev) => [...prev, ...r.attachments]);
    } catch (e) {
      toast.error(`上传失败：${(e as Error).message}`);
    } finally {
      setUploading(false);
    }
  }

  async function send() {
    const msg = input.trim();
    const atts = attachments;
    if ((!msg && atts.length === 0) || sending || running) return;
    setSending(true);
    setInput("");
    setAttachments([]);
    try {
      await api.sendConversationMessage(conversationId, msg, atts.length ? atts : undefined);
      setRunning(true);
    } catch (e) {
      toast.error(`发送失败：${(e as Error).message}`);
      setInput(msg);
      setAttachments(atts);
    } finally {
      setSending(false);
    }
  }

  async function stop() {
    if (stopping) return;
    setStopping(true);
    try {
      await api.stopConversation(conversationId);
    } catch (e) {
      toast.error(`停止失败：${(e as Error).message}`);
    } finally {
      setStopping(false);
    }
  }

  async function changeProfile(id: number | null) {
    try {
      await api.updateConversationProfile(conversationId, id);
      onConvUpdated?.();
    } catch (e) {
      toast.error(`切换模型失败：${(e as Error).message}`);
    }
  }

  return (
    <>
      <div className="flex min-w-0 flex-wrap items-center gap-2 border-b px-4 py-2.5">
        <span className="bg-tone-violet/10 text-tone-violet flex size-6 items-center justify-center rounded">
          <Code2 className="size-3.5" />
        </span>
        <span className="max-w-56 min-w-0 truncate text-sm font-medium">{conv?.title || "审计会话"}</span>
        {running && (
          <span className="text-tone-blue inline-flex items-center gap-1 rounded bg-blue-500/15 px-1.5 py-0.5 text-[12px] font-medium">
            <span className="size-1 animate-pulse rounded-full bg-blue-500" />
            审计中
          </span>
        )}
        <div className="text-muted-foreground ml-auto flex min-w-0 items-center justify-end gap-x-3 text-xs tabular-nums">
          {tokenTotal.turns > 0 && <span title="模型调用轮次">{tokenTotal.turns} 轮</span>}
          {tokenTotal.any && (
            <span className="min-w-0 truncate" title="输入 / 缓存读取 / 输出 token">
              in {fmtTokens(tokenTotal.i)} · cache {fmtTokens(tokenTotal.cr)} · out {fmtTokens(tokenTotal.o)}
            </span>
          )}
        </div>
      </div>

      <ScrollArea type="auto" className="min-h-0 min-w-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
        <div className="max-w-full min-w-0 px-4 py-3">
          {messages.length === 0 && !running ? (
            <div className="flex flex-col items-center gap-2 py-10 text-center text-sm">
              <p className="text-foreground font-medium">直接说出要审计的源码目录即可建任务并开扫</p>
              <p className="text-muted-foreground max-w-md text-xs">
                例如「审计
                /srv/repos/order-service，重点看越权和注入」。任务建好后到「审计任务」页看实时进度、候选与报告；也可继续在这里让我复核候选。
              </p>
            </div>
          ) : (
            <>
              {hasMore && (
                <div className="text-muted-foreground/70 pb-2 text-center text-[12px]">向上滚动加载更早的消息…</div>
              )}
              <Transcript activity={messages} live={running} chat fetchDetail={fetchDetail} />
            </>
          )}
        </div>
      </ScrollArea>

      <Composer
        value={input}
        onChange={setInput}
        onSend={() => void send()}
        disabled={running || sending}
        placeholder={running ? "审计进行中，请稍候…" : "补充审计要求，Enter 发送…"}
        running={running}
        onStop={() => void stop()}
        stopDisabled={stopping}
        attachments={attachments}
        onPickFiles={(f) => void pickFiles(f)}
        onRemoveAttachment={(path) => setAttachments((p) => p.filter((x) => x.path !== path))}
        uploading={uploading}
      />
      <LLMRow
        profiles={profiles}
        selected={conv?.llm_profile_id ?? null}
        onChange={(id) => void changeProfile(id)}
        disabled={running || sending}
      />
    </>
  );
}
