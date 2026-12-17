"use client";

import * as React from "react";

import { ArrowDownIcon, ChevronDownIcon, CopyIcon, PauseIcon, PlayIcon } from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { sseUrl } from "@/lib/api";
import type { LogLine } from "@/lib/types";
import { cn } from "@/lib/utils";

const levelTone: Record<LogLine["level"], string> = {
  info: "text-foreground/80",
  warn: "text-tone-amber",
  error: "text-tone-red",
};
const levelDot: Record<LogLine["level"], string> = {
  info: "bg-muted-foreground/40",
  warn: "bg-amber-500",
  error: "bg-red-500",
};
const levelLabel: Record<LogLine["level"], string> = {
  info: "信息",
  warn: "警告",
  error: "错误",
};

function fmtTime(ts: string) {
  const d = new Date(ts);
  if (isNaN(d.getTime())) return "";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

type LogRowProps = {
  line: LogLine;
  open: boolean;
  onToggle: (seq: number) => void;
  onFilterTag: (tag: string) => void;
  onCopy: (line: LogLine) => void;
};

// 单行独立 memo：日志流持续追加时，只要 line 引用与展开态不变就跳过重渲染。
// 之前每来一帧 SSE 都要重算整张表(每行都跑 cn()/tailwind-merge + 时间格式化)，
// 展开事件排在这些重渲染后面，所以点起来像卡住。
const LogRow = React.memo(function LogRow({ line, open, onToggle, onFilterTag, onCopy }: LogRowProps) {
  const { level, tag, text, seq } = line;
  const body = tag && text.startsWith("[" + tag + "]") ? text.slice(tag.length + 2).trimStart() : text;
  return (
    <div className="border-border/40 flex flex-col border-b last:border-0">
      {/* biome-ignore lint/a11y/noStaticElementInteractions lint/a11y/useKeyWithClickEvents: 单击整行是展开增强，行内含 tag/箭头两个嵌套按钮，无法提升为可聚焦控件；键盘可访问的主操作由箭头按钮承担。 */}
      <div
        className="flex cursor-pointer items-start gap-2 px-1 py-0.5 hover:bg-muted/40"
        title="单击展开 / 收起详情"
        onClick={() => {
          // 拖选日志文本时浏览器仍会派发 click，选中态下不误触展开。
          if (window.getSelection()?.toString()) return;
          onToggle(seq);
        }}
      >
        <span className={`mt-1.5 size-1.5 shrink-0 rounded-full ${levelDot[level]}`} />
        <span className="shrink-0 tabular-nums text-muted-foreground">{fmtTime(line.ts)}</span>
        {tag && (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onFilterTag(tag);
            }}
            title="按此 tag 过滤"
            className="shrink-0 rounded bg-muted px-1 text-[12px] text-foreground/70 hover:bg-primary/10 hover:text-primary"
          >
            {tag}
          </button>
        )}
        <span className={`min-w-0 flex-1 whitespace-pre-wrap break-words ${levelTone[level]}`}>{body}</span>
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onToggle(seq);
          }}
          aria-label={open ? "收起详情" : "展开详情"}
          aria-expanded={open}
          className="text-muted-foreground hover:text-foreground shrink-0 rounded p-0.5"
        >
          <ChevronDownIcon className={cn("size-3.5 transition-transform", open && "rotate-180")} />
        </button>
      </div>
      {open && (
        <div className="border-border/60 bg-muted/30 mx-4 mb-1.5 rounded-md border p-2.5">
          <div className="text-muted-foreground mb-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">
            <span>{fmtTime(line.ts)}</span>
            <span className={levelTone[level]}>{levelLabel[level]}</span>
            {tag && <span>#{tag}</span>}
            <span>#seq {seq}</span>
            {line.db_id !== undefined && <span>#db {line.db_id}</span>}
            <Button
              size="icon-xs"
              variant="ghost"
              className="ml-auto"
              onClick={() => onCopy(line)}
              aria-label="复制正文"
              title="复制正文"
            >
              <CopyIcon />
            </Button>
          </div>
          <pre className="text-foreground/85 m-0 max-h-64 overflow-auto whitespace-pre-wrap break-words font-mono text-[12px] leading-relaxed">
            {text}
          </pre>
        </div>
      )}
    </div>
  );
});

export default function LogsPage() {
  const [lines, setLines] = React.useState<LogLine[]>([]);
  const [q, setQ] = React.useState("");
  const [level, setLevel] = React.useState<"all" | LogLine["level"]>("all");
  const [loadingHistory, setLoadingHistory] = React.useState(false);
  const [hasMore, setHasMore] = React.useState(false);
  // 版式层：连接状态收进工具栏圆点；滚动跟随交给面板右下角的「回到最新」。
  const [connected, setConnected] = React.useState(false);
  const [expanded, setExpanded] = React.useState<number | null>(null);
  // 暂停缓冲：onmessage 继续入 buf，但不 flush；恢复时一次性 flush。
  const [paused, setPaused] = React.useState(false);
  const pausedRef = React.useRef(false);
  const flushRef = React.useRef<() => void>(() => {});
  const [pausedBuffered, setPausedBuffered] = React.useState(0);
  // 贴底跟随：离开底部就不再抢滚动，积压条数显示在浮动按钮上。
  const [atBottom, setAtBottom] = React.useState(true);
  const atBottomRef = React.useRef(true);
  const maxSeqRef = React.useRef(0);
  const awayMaxSeqRef = React.useRef(0);
  const bottom = React.useRef<HTMLDivElement>(null);
  maxSeqRef.current = lines.length ? lines[lines.length - 1].seq : 0;

  // Minimum db_id seen — used as the cursor for loading older history.
  const minDbId = React.useMemo(() => {
    let min = 0;
    for (const l of lines) {
      if (l.db_id && (min === 0 || l.db_id < min)) min = l.db_id;
    }
    return min;
  }, [lines]);

  // Live tail via SSE. on connect, replays whatever is in the ring (includes
  // DB-restored history from the last 100 rows written before restart).
  React.useEffect(() => {
    const es = new EventSource(sseUrl("/api/logs/stream?since=0"));
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);

    // 攒批：高频日志合并成一次 setState(150ms 一帧)，避免每条日志都重渲染整张列表。
    const buf: LogLine[] = [];
    let timer: ReturnType<typeof setTimeout> | null = null;
    const flush = () => {
      timer = null;
      if (!buf.length || pausedRef.current) return; // 暂停期间不入列表，事件留在 buf 里
      const batch = buf.splice(0, buf.length);
      setLines((prev) => {
        const seen = new Set(prev.map((x) => x.seq));
        const fresh = batch.filter((x) => !seen.has(x.seq));
        if (!fresh.length) return prev;
        return prev.concat(fresh).slice(-3000);
      });
    };
    const schedule = () => {
      if (timer === null && !pausedRef.current) timer = setTimeout(flush, 150);
    };
    flushRef.current = flush;
    es.onmessage = (e) => {
      try {
        buf.push(JSON.parse(e.data) as LogLine);
        if (pausedRef.current) {
          setPausedBuffered(buf.length); // 显示暂停期间累积的条数
        } else schedule();
      } catch {
        /* ignore malformed frame */
      }
    };
    return () => {
      if (timer !== null) clearTimeout(timer);
      es.close();
    };
  }, []);

  const togglePause = React.useCallback(() => {
    setPaused((prev) => {
      const next = !prev;
      pausedRef.current = next;
      if (!next) {
        setPausedBuffered(0);
        flushRef.current(); // 恢复：立刻把暂停期间累积的事件刷进列表
      }
      return next;
    });
  }, []);

  // Mark "has more" once we have any db_id in view.
  React.useEffect(() => {
    if (minDbId > 1) setHasMore(true);
  }, [minDbId]);

  // 回到最新：恢复贴底跟随，同时清掉积压计数。
  const jumpToLatest = React.useCallback(() => {
    atBottomRef.current = true;
    setAtBottom(true);
    bottom.current?.scrollIntoView({ block: "end" });
  }, []);

  async function loadOlderHistory() {
    if (loadingHistory) return;
    setLoadingHistory(true);
    try {
      const params = minDbId > 0 ? `?before=${minDbId}&limit=200` : `?limit=200`;
      const res = await fetch(`/api/logs/history${params}`);
      if (!res.ok) return;
      const data = (await res.json()) as { items: LogLine[]; has_more: boolean };
      if (data.items?.length) {
        // Assign synthetic seq numbers below current minimum to keep dedup working.
        setLines((prev) => {
          const minSeq = prev.reduce((m, l) => Math.min(m, l.seq ?? 0), 0);
          const older = data.items.map((l, i) => ({
            ...l,
            seq: minSeq - data.items.length + i,
          }));
          // Prepend, dedup by db_id, cap at 5000.
          const merged = [...older, ...prev];
          const seen = new Set<number>();
          const deduped = merged.filter((l) => {
            if (!l.db_id) return true;
            if (seen.has(l.db_id)) return false;
            seen.add(l.db_id);
            return true;
          });
          return deduped.slice(-5000);
        });
      }
      setHasMore(data.has_more ?? false);
    } finally {
      setLoadingHistory(false);
    }
  }

  const filtered = React.useMemo(() => {
    const needle = q.trim().toLowerCase();
    return lines.filter(
      (l) =>
        (level === "all" || l.level === level) &&
        (!needle || l.text.toLowerCase().includes(needle) || l.tag.toLowerCase().includes(needle)),
    );
  }, [lines, q, level]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: filtered 变化后要重新贴底，effect 体内有意不读它
  React.useEffect(() => {
    if (atBottomRef.current) bottom.current?.scrollIntoView();
  }, [filtered]);

  const counts = React.useMemo(() => {
    let warn = 0,
      error = 0;
    for (const l of lines) {
      if (l.level === "warn") warn++;
      else if (l.level === "error") error++;
    }
    return { warn, error, total: lines.length };
  }, [lines]);

  // 离开底部后积压了多少条：按离开时的最大 seq 算，过滤不影响计数。
  const freshCount = React.useMemo(() => {
    if (atBottom) return 0;
    let n = 0;
    for (const l of lines) if (l.seq > awayMaxSeqRef.current) n++;
    return n;
  }, [lines, atBottom]);

  // 行组件靠这几个稳定引用来命中 memo，单击时只有涉及的行重渲染。
  const toggleRow = React.useCallback((seq: number) => {
    setExpanded((prev) => (prev === seq ? null : seq));
  }, []);

  const copyLine = React.useCallback(async (l: LogLine) => {
    try {
      await navigator.clipboard.writeText(l.text);
      toast.success("已复制日志正文");
    } catch {
      toast.error("复制失败，请手动选择文本");
    }
  }, []);

  return (
    <PageShell mode="fullHeight" className="gap-3 px-4 py-4 md:px-6 md:py-6">
      <PageHeader
        title="系统日志"
        scope="全局"
        description="后端实时日志流（planner / worker / 数据库 / 流量 …）"
        actions={
          <span className="text-muted-foreground shrink-0 text-xs tabular-nums">
            {counts.total} 行 · <span className="text-tone-amber">{counts.warn} 警告</span> ·{" "}
            <span className="text-tone-red">{counts.error} 错误</span>
          </span>
        }
      />

      <div className="flex min-h-0 flex-1 flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {/* 连接状态收进圆点，不额外占一行；断开时转灰。 */}
          <span
            className={cn(
              "inline-flex shrink-0 items-center gap-1.5 text-[12px]",
              connected ? "text-tone-green" : "text-muted-foreground",
            )}
            title={connected ? "实时日志流已连接" : "日志流已断开，重连中"}
          >
            <span className={cn("size-1.5 rounded-full", connected ? "bg-emerald-500" : "bg-muted-foreground/40")} />
            {connected ? "实时" : "已断开"}
          </span>
          {paused && (
            <span
              className="inline-flex shrink-0 items-center gap-1.5 text-[12px] text-tone-amber"
              title="日志流已暂停，事件仍在缓冲"
            >
              已暂停{pausedBuffered > 0 ? ` · 缓冲 ${pausedBuffered} 条` : ""}
            </span>
          )}
          <Input
            placeholder="过滤(文本 / tag)…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            className="h-8 max-w-xs font-mono text-xs"
          />
          <div className="flex gap-1">
            {(["all", "info", "warn", "error"] as const).map((lv) => (
              <Button
                key={lv}
                size="sm"
                variant={level === lv ? "default" : "outline"}
                className="h-8"
                onClick={() => setLevel(lv)}
              >
                {lv === "all" ? "全部" : levelLabel[lv]}
              </Button>
            ))}
          </div>
          <Button
            size="sm"
            variant={paused ? "default" : "outline"}
            className="h-8"
            onClick={togglePause}
            title={paused ? "恢复实时日志流并刷入缓冲" : "暂停实时日志流（事件继续缓冲）"}
          >
            {paused ? <PlayIcon className="mr-1.5 size-3.5" /> : <PauseIcon className="mr-1.5 size-3.5" />}
            {paused ? "恢复" : "暂停缓冲"}
          </Button>
          <Button
            size="sm"
            variant="destructive"
            className="h-8"
            onClick={() => {
              setLines([]);
              setExpanded(null);
              awayMaxSeqRef.current = 0;
              atBottomRef.current = true;
              setAtBottom(true);
            }}
          >
            清空
          </Button>
        </div>

        <div className="relative flex min-h-0 flex-1 flex-col">
          <div
            onScroll={(e) => {
              const el = e.currentTarget;
              const near = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
              if (near === atBottomRef.current) return;
              atBottomRef.current = near;
              // 刚离开底部时记下当时的最大 seq，之后新增的才算积压。
              if (!near) awayMaxSeqRef.current = maxSeqRef.current;
              setAtBottom(near);
            }}
            className="min-h-0 flex-1 overflow-auto rounded-lg border bg-card p-2 font-mono text-xs leading-relaxed"
          >
            {hasMore && (
              <div className="flex justify-center py-2">
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-xs"
                  disabled={loadingHistory}
                  onClick={loadOlderHistory}
                >
                  {loadingHistory ? "加载中…" : "加载更早日志"}
                </Button>
              </div>
            )}
            {filtered.length === 0 ? (
              <p className="py-10 text-center text-muted-foreground">暂无日志。</p>
            ) : (
              filtered.map((l) => (
                <LogRow
                  key={l.seq}
                  line={l}
                  open={expanded === l.seq}
                  onToggle={toggleRow}
                  onFilterTag={setQ}
                  onCopy={copyLine}
                />
              ))
            )}
            <div ref={bottom} />
          </div>
          {!atBottom && (
            <Button
              size="sm"
              className="absolute right-3 bottom-3 z-10 gap-1 rounded-full shadow-lg"
              onClick={jumpToLatest}
              aria-label="回到最新日志"
              title="回到最新日志"
            >
              <ArrowDownIcon className="size-3.5" />
              回到最新{freshCount > 0 ? ` · ${freshCount} 条新日志` : ""}
            </Button>
          )}
        </div>
      </div>
    </PageShell>
  );
}
