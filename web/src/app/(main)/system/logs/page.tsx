"use client";

import * as React from "react";

import { ChevronDownIcon, CopyIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { ConfirmDialog } from "@/components/confirm-dialog";
import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { TablePagination } from "@/components/table-pagination";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { SortableHead } from "@/components/ui/sortable-head";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { http, sseUrl } from "@/lib/api";
import type { SortDirection } from "@/lib/sort-preference";
import type { LogLine } from "@/lib/types";
import { cn } from "@/lib/utils";

type Level = LogLine["level"];
type LevelFilter = "all" | Level;
type RangeKey = "24h" | "7d" | "30d";
type LogSortField = "ts";
type PendingAction = "clear" | "delete" | null;

const RANGE_HOURS: Record<RangeKey, number> = { "24h": 24, "7d": 24 * 7, "30d": 24 * 30 };

const levelTone: Record<Level, string> = {
  info: "text-foreground/80",
  warn: "text-tone-amber",
  error: "text-tone-red",
};

const levelLabel: Record<Level, string> = {
  info: "信息",
  warn: "警告",
  error: "错误",
};

function fmtTime(ts: string) {
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return "";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function minDbIdOf(items: LogLine[]): number {
  let min = 0;
  for (const line of items) {
    if (line.db_id && line.db_id > 0 && (min === 0 || line.db_id < min)) min = line.db_id;
  }
  return min;
}

function displayText(line: LogLine): string {
  const prefix = line.tag ? `[${line.tag}]` : "";
  return prefix && line.text.startsWith(prefix) ? line.text.slice(prefix.length).trimStart() : line.text;
}

export default function LogsPage() {
  const [lines, setLines] = React.useState<LogLine[]>([]);
  const [q, setQ] = React.useState("");
  const [level, setLevel] = React.useState<LevelFilter>("all");
  const [range, setRange] = React.useState<RangeKey>("7d");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [sortField, setSortField] = React.useState<LogSortField>("ts");
  const [sortDirection, setSortDirection] = React.useState<SortDirection>("desc");
  const [selected, setSelected] = React.useState<Set<number>>(() => new Set());
  const [expanded, setExpanded] = React.useState<number | null>(null);
  const [connected, setConnected] = React.useState(false);
  const [loadingHistory, setLoadingHistory] = React.useState(false);
  const [pendingAction, setPendingAction] = React.useState<PendingAction>(null);
  const [busy, setBusy] = React.useState(false);

  const dbIdCursorRef = React.useRef(0);
  // SSE 去重用持久 Set：每批只查新增的 batch，不再为每条日志重建全量 prev 的 Set。
  const seenSeqRef = React.useRef<Set<number>>(new Set());

  React.useEffect(() => {
    const es = new EventSource(sseUrl("/api/logs/stream?since=0"));
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);

    const buf: LogLine[] = [];
    let timer: ReturnType<typeof setTimeout> | null = null;
    const flush = () => {
      timer = null;
      if (!buf.length) return;
      const batch = buf.splice(0, buf.length);
      setLines((prev) => {
        const fresh: LogLine[] = [];
        for (const line of batch) {
          if (seenSeqRef.current.has(line.seq)) continue;
          seenSeqRef.current.add(line.seq);
          fresh.push(line);
        }
        if (!fresh.length) return prev;
        const next = prev.concat(fresh).slice(-3000);
        // 被 slice 淘汰的 seq 从去重 Set 移除，避免长期运行后 Set 无限增长。
        if (next.length < prev.length + fresh.length) {
          const live = new Set(next.map((x) => x.seq));
          for (const seq of seenSeqRef.current) {
            if (!live.has(seq)) seenSeqRef.current.delete(seq);
          }
        }
        const cursor = minDbIdOf(next);
        if (cursor > 0 && (dbIdCursorRef.current === 0 || cursor < dbIdCursorRef.current)) {
          dbIdCursorRef.current = cursor;
        }
        return next;
      });
    };
    const schedule = () => {
      if (timer === null) timer = setTimeout(flush, 150);
    };
    es.onmessage = (event) => {
      try {
        buf.push(JSON.parse(event.data) as LogLine);
        schedule();
      } catch {
        /* ignore malformed frame */
      }
    };
    return () => {
      if (timer !== null) clearTimeout(timer);
      es.close();
    };
  }, []);

  const loadOlderHistory = React.useCallback(async (): Promise<boolean> => {
    setLoadingHistory(true);
    try {
      const before = dbIdCursorRef.current;
      const params = before > 0 ? `?before=${before}&limit=200` : `?limit=200`;
      const res = await fetch(`/api/logs/history${params}`);
      if (!res.ok) return false;
      const data = (await res.json()) as { items?: LogLine[] | null; has_more?: boolean };
      const items = data.items ?? [];
      if (items.length) {
        let nextCursor = before;
        for (const item of items) {
          if (item.db_id && item.db_id > 0 && (nextCursor === 0 || item.db_id < nextCursor)) {
            nextCursor = item.db_id;
          }
        }
        if (nextCursor > 0) dbIdCursorRef.current = nextCursor;
        setLines((prev) => {
          const minSeq = prev.reduce((m, l) => Math.min(m, l.seq ?? 0), 0);
          const older = items.map((l, i) => ({ ...l, seq: minSeq - items.length + i }));
          for (const l of older) seenSeqRef.current.add(l.seq);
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
      return data.has_more === true;
    } finally {
      setLoadingHistory(false);
    }
  }, []);

  React.useEffect(() => {
    let cancelled = false;
    void (async () => {
      for (let i = 0; i < 5; i++) {
        if (cancelled) return;
        const more = await loadOlderHistory();
        if (cancelled) return;
        if (!more) break;
      }
    })().catch(() => {
      // 初始历史拉取失败时保留 SSE 实时数据，不做额外处理。
    });
    return () => {
      cancelled = true;
    };
  }, [loadOlderHistory]);

  React.useEffect(() => {
    setSelected((prev) => {
      if (prev.size === 0) return prev;
      const live = new Set(lines.map((l) => l.seq));
      let changed = false;
      const next = new Set<number>();
      for (const seq of prev) {
        if (live.has(seq)) next.add(seq);
        else changed = true;
      }
      return changed ? next : prev;
    });
  }, [lines]);

  const counts = React.useMemo(() => {
    let warn = 0;
    let error = 0;
    for (const line of lines) {
      if (line.level === "warn") warn++;
      else if (line.level === "error") error++;
    }
    return { warn, error, total: lines.length };
  }, [lines]);

  const filtered = React.useMemo(() => {
    const needle = q.trim().toLowerCase();
    const cutoff = Date.now() - RANGE_HOURS[range] * 3600_000;
    // 每条日志只解析一次时间戳，过滤与排序复用，避免 O(n) 次重复 new Date。
    const rows: { line: LogLine; ts: number }[] = [];
    for (const line of lines) {
      if (level !== "all" && line.level !== level) continue;
      if (needle && !line.text.toLowerCase().includes(needle) && !line.tag.toLowerCase().includes(needle)) continue;
      const ts = new Date(line.ts).getTime();
      if (!Number.isFinite(ts) || ts < cutoff) continue;
      rows.push({ line, ts });
    }
    rows.sort((a, b) => (sortDirection === "asc" ? a.ts - b.ts : b.ts - a.ts));
    return rows.map((r) => r.line);
  }, [lines, q, level, range, sortDirection]);

  const totalPages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const pageRows = React.useMemo(
    () => filtered.slice((safePage - 1) * pageSize, safePage * pageSize),
    [filtered, safePage, pageSize],
  );

  const allPageSelected = pageRows.length > 0 && pageRows.every((line) => selected.has(line.seq));
  const somePageSelected = pageRows.some((line) => selected.has(line.seq));

  const selectAllOnPage = React.useCallback(
    (checked: boolean) => {
      setSelected((prev) => {
        const next = new Set(prev);
        for (const line of pageRows) {
          if (checked) next.add(line.seq);
          else next.delete(line.seq);
        }
        return next;
      });
    },
    [pageRows],
  );

  const toggleRow = React.useCallback((seq: number) => {
    setExpanded((prev) => (prev === seq ? null : seq));
  }, []);

  const toggleOne = React.useCallback((seq: number, checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (checked) next.add(seq);
      else next.delete(seq);
      return next;
    });
  }, []);

  const handleSort = React.useCallback((field: LogSortField) => {
    setSortField(field);
    setSortDirection((prev) => (prev === "asc" ? "desc" : "asc"));
  }, []);

  const copyLine = React.useCallback(async (line: LogLine) => {
    try {
      await navigator.clipboard.writeText(line.text);
      toast.success("已复制日志正文");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "复制失败，请手动选择文本");
    }
  }, []);

  const dbIds = React.useMemo(() => {
    if (selected.size === 0) return [];
    const seqToDbId = new Map<number, number>();
    for (const line of lines) {
      if (line.db_id && line.db_id > 0) seqToDbId.set(line.seq, line.db_id);
    }
    const ids: number[] = [];
    const dedup = new Set<number>();
    for (const seq of selected) {
      const dbId = seqToDbId.get(seq);
      if (dbId !== undefined && !dedup.has(dbId)) {
        dedup.add(dbId);
        ids.push(dbId);
      }
    }
    return ids;
  }, [selected, lines]);

  const deleteSelected = React.useCallback(async () => {
    if (dbIds.length === 0) {
      toast.error("所选日志没有可删除的数据库记录");
      return;
    }
    setBusy(true);
    try {
      const res = await http<{ deleted: number }>("/logs/delete", {
        method: "POST",
        body: JSON.stringify({ db_ids: dbIds }),
      });
      const gone = new Set(dbIds);
      // 先按当前 lines 算出被删的 seq，在 updater 外同步去重 Set，避免副作用进 updater。
      for (const l of lines) {
        if (l.db_id !== undefined && gone.has(l.db_id)) seenSeqRef.current.delete(l.seq);
      }
      setLines((prev) => prev.filter((l) => !(l.db_id !== undefined && gone.has(l.db_id))));
      setSelected(new Set());
      setExpanded(null);
      toast.success(`已删除 ${res.deleted} 条日志`);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "批量删除失败");
    } finally {
      setBusy(false);
    }
  }, [dbIds, lines]);

  const clearAll = React.useCallback(async () => {
    setBusy(true);
    try {
      const res = await http<{ cleared: number }>("/logs/clear", { method: "POST" });
      setLines([]);
      seenSeqRef.current.clear();
      dbIdCursorRef.current = 0;
      setSelected(new Set());
      setExpanded(null);
      toast.success(`已清空 ${res.cleared} 条日志`);
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "清空失败");
    } finally {
      setBusy(false);
    }
  }, []);

  const refresh = React.useCallback(async () => {
    try {
      await loadOlderHistory();
      toast.success("已刷新");
    } catch (error) {
      toast.error(error instanceof Error ? error.message : "刷新失败");
    }
  }, [loadOlderHistory]);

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

      <div className="flex min-h-0 flex-1 flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={cn(
              "inline-flex shrink-0 items-center gap-1.5 text-[12px]",
              connected ? "text-tone-green" : "text-muted-foreground",
            )}
            title={connected ? "实时日志流已连接" : "日志流已断开，重连中"}
          >
            <span className={cn("size-1.5 rounded-full bg-current")} />
            {connected ? "实时" : "已断开"}
          </span>

          <span className="text-muted-foreground shrink-0 text-[12px]">时间</span>
          <Select
            value={range}
            onValueChange={(value) => {
              setRange(value as RangeKey);
              setPage(1);
            }}
          >
            <SelectTrigger size="sm" className="h-8 w-32">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="24h">最近24小时</SelectItem>
              <SelectItem value="7d">最近7天</SelectItem>
              <SelectItem value="30d">最近30天</SelectItem>
            </SelectContent>
          </Select>

          <span className="text-muted-foreground shrink-0 text-[12px]">级别</span>
          <div className="flex gap-1">
            {(["all", "info", "warn", "error"] as const).map((item) => (
              <Button
                key={item}
                size="sm"
                variant={level === item ? "default" : "outline"}
                className="h-8"
                onClick={() => {
                  setLevel(item);
                  setPage(1);
                }}
              >
                {item === "all" ? "全部" : levelLabel[item]}
              </Button>
            ))}
          </div>

          <Input
            placeholder="过滤（文本 / tag）…"
            value={q}
            onChange={(event) => {
              setQ(event.target.value);
              setPage(1);
            }}
            className="h-8 w-56 font-mono text-xs"
          />

          <div className="flex-1" />

          <Button size="sm" variant="outline" className="h-8" disabled={loadingHistory} onClick={() => void refresh()}>
            <RefreshCwIcon />
            刷新
          </Button>
          <Button size="sm" variant="destructive" className="h-8" onClick={() => setPendingAction("clear")}>
            <Trash2Icon />
            清空
          </Button>
        </div>

        {selected.size > 0 && (
          <div className="border-primary/20 bg-primary/10 text-primary flex flex-wrap items-center gap-2 rounded-lg border px-3 py-1.5 text-xs">
            <span className="font-medium tabular-nums">已选 {selected.size} 条</span>
            <Button variant="link" size="sm" className="text-primary h-7 px-1" onClick={() => selectAllOnPage(true)}>
              选中本页
            </Button>
            <Button variant="link" size="sm" className="text-primary h-7 px-1" onClick={() => setSelected(new Set())}>
              取消选择
            </Button>
            <div className="flex-1" />
            <Button size="sm" variant="destructive" onClick={() => setPendingAction("delete")}>
              <Trash2Icon />
              批量删除
            </Button>
          </div>
        )}

        <div className="bg-card flex min-h-0 flex-1 flex-col overflow-hidden rounded-lg border">
          <div className="min-h-0 flex-1 overflow-auto">
            <Table className="table-fixed">
              <colgroup>
                <col style={{ width: 44 }} />
                <col style={{ width: 76 }} />
                <col style={{ width: 172 }} />
                <col style={{ width: 80 }} />
                <col style={{ width: 136 }} />
                <col />
                <col style={{ width: 68 }} />
              </colgroup>
              <TableHeader className="bg-card sticky top-0 z-10">
                <TableRow>
                  <TableHead>
                    <Checkbox
                      aria-label="全选当前页"
                      checked={allPageSelected || (somePageSelected && "indeterminate")}
                      onCheckedChange={(checked) => selectAllOnPage(checked === true)}
                    />
                  </TableHead>
                  <TableHead className="text-left">#seq</TableHead>
                  <SortableHead<LogSortField>
                    field={sortField}
                    label="时间"
                    activeField={sortField}
                    direction={sortDirection}
                    align="left"
                    onSort={handleSort}
                  />
                  <TableHead className="text-left">级别</TableHead>
                  <TableHead className="text-left">标签</TableHead>
                  <TableHead className="text-left">日志内容</TableHead>
                  <TableHead className="text-left">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pageRows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="text-muted-foreground py-10 text-center">
                      暂无日志。
                    </TableCell>
                  </TableRow>
                ) : (
                  pageRows.flatMap((line) => {
                    const open = expanded === line.seq;
                    const rows = [
                      <TableRow key={line.seq} data-state={selected.has(line.seq) ? "selected" : undefined}>
                        <TableCell>
                          <Checkbox
                            aria-label={`选择 seq ${line.seq}`}
                            checked={selected.has(line.seq)}
                            onCheckedChange={(checked) => toggleOne(line.seq, checked === true)}
                          />
                        </TableCell>
                        <TableCell className="text-muted-foreground text-left font-mono text-xs tabular-nums">
                          {line.seq}
                        </TableCell>
                        <TableCell className="text-left font-mono text-xs tabular-nums">{fmtTime(line.ts)}</TableCell>
                        <TableCell className="text-left">
                          <span className={cn("inline-flex items-center gap-1.5 text-xs", levelTone[line.level])}>
                            <span className="size-1.5 rounded-full bg-current" />
                            {levelLabel[line.level]}
                          </span>
                        </TableCell>
                        <TableCell className="text-left">
                          {line.tag ? (
                            <button
                              type="button"
                              className="bg-muted hover:bg-primary/10 hover:text-primary block max-w-full truncate rounded px-1 font-mono text-[11px]"
                              onClick={() => {
                                setQ(line.tag);
                                setPage(1);
                              }}
                              title={`按此 tag 过滤：${line.tag}`}
                            >
                              {line.tag}
                            </button>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </TableCell>
                        <TableCell className="max-w-0 text-left">
                          <button
                            type="button"
                            className="block w-full truncate text-left font-mono text-xs"
                            onClick={() => toggleRow(line.seq)}
                            title="展开 / 收起详情"
                          >
                            {displayText(line)}
                          </button>
                        </TableCell>
                        <TableCell className="text-left">
                          <Button
                            size="icon-xs"
                            variant="ghost"
                            aria-label={open ? "收起详情" : "展开详情"}
                            aria-expanded={open}
                            onClick={() => toggleRow(line.seq)}
                          >
                            <ChevronDownIcon className={cn("transition-transform", open && "rotate-180")} />
                          </Button>
                        </TableCell>
                      </TableRow>,
                    ];
                    if (open) {
                      rows.push(
                        <TableRow key={`${line.seq}-detail`}>
                          <TableCell colSpan={7} className="bg-muted/30 p-0 text-left">
                            <div className="border-border/60 m-2 rounded-md border p-2.5">
                              <div className="text-muted-foreground mb-2 grid grid-cols-2 gap-x-4 gap-y-1 text-[12px] sm:grid-cols-5">
                                <span>
                                  seq：<span className="text-foreground">{line.seq}</span>
                                </span>
                                <span>
                                  db_id：<span className="text-foreground">{line.db_id ?? "-"}</span>
                                </span>
                                <span>
                                  时间：<span className="text-foreground">{fmtTime(line.ts)}</span>
                                </span>
                                <span className={levelTone[line.level]}>级别：{levelLabel[line.level]}</span>
                                <span>
                                  标签：<span className="text-foreground">{line.tag || "-"}</span>
                                </span>
                              </div>
                              <div className="mb-1.5 flex justify-end">
                                <Button
                                  size="icon-xs"
                                  variant="ghost"
                                  aria-label="复制正文"
                                  title="复制正文"
                                  onClick={() => void copyLine(line)}
                                >
                                  <CopyIcon />
                                </Button>
                              </div>
                              <pre className="text-foreground/85 m-0 max-h-64 overflow-auto font-mono text-[12px] leading-relaxed break-all whitespace-pre-wrap">
                                {line.text}
                              </pre>
                            </div>
                          </TableCell>
                        </TableRow>,
                      );
                    }
                    return rows;
                  })
                )}
              </TableBody>
            </Table>
          </div>
          <TablePagination
            page={page}
            pageSize={pageSize}
            total={filtered.length}
            onPageChange={setPage}
            onPageSizeChange={(size) => {
              setPageSize(size);
              setPage(1);
            }}
            pageSizeOptions={[10, 20, 50, 100]}
          />
        </div>
      </div>

      <ConfirmDialog
        open={pendingAction === "clear"}
        onOpenChange={(open) => !open && setPendingAction(null)}
        title="确认清空全部日志？"
        description="将删除全部日志，删除后不可恢复。"
        confirmLabel="确认清空"
        danger
        busy={busy}
        onConfirm={() => clearAll()}
      />
      <ConfirmDialog
        open={pendingAction === "delete"}
        onOpenChange={(open) => !open && setPendingAction(null)}
        title={`确认删除选中的 ${selected.size} 条日志？`}
        description="将删除所选日志，删除后不可恢复。"
        confirmLabel="批量删除"
        danger
        busy={busy}
        onConfirm={() => deleteSelected()}
      />
    </PageShell>
  );
}
