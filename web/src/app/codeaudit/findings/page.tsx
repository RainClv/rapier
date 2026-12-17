"use client";

import * as React from "react";
import { Suspense } from "react";

import { useRouter, useSearchParams } from "next/navigation";

import {
  ArrowUpRight,
  BugIcon,
  CheckCircle2,
  Code2,
  FileSearch2,
  SearchIcon,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { fmtStamp } from "@/lib/time";
import type { AuditCandidate, AuditTask } from "@/lib/types";
import { cn } from "@/lib/utils";

const SEVERITY_META: Record<string, { label: string; cls: string; tone: string }> = {
  critical: { label: "严重", cls: "text-tone-red bg-tone-red/10 border-tone-red/30", tone: "text-tone-red" },
  high: { label: "高危", cls: "text-tone-red bg-tone-red/10 border-tone-red/30", tone: "text-tone-red" },
  medium: { label: "中危", cls: "text-tone-amber bg-tone-amber/10 border-tone-amber/30", tone: "text-tone-amber" },
  low: { label: "低危", cls: "text-tone-blue bg-tone-blue/10 border-tone-blue/30", tone: "text-tone-blue" },
  info: { label: "提示", cls: "text-muted-foreground bg-muted border-border", tone: "text-muted-foreground" },
};

const STATUS_LABEL: Record<string, string> = {
  open: "待复核",
  confirmed: "已确认",
  false_positive: "误报",
  ignored: "已忽略",
  fixed: "已修复",
};

const STATUS_TONE: Record<string, string> = {
  open: "text-tone-amber bg-tone-amber/10 border-tone-amber/30",
  confirmed: "text-tone-red bg-tone-red/10 border-tone-red/30",
  false_positive: "text-muted-foreground bg-muted border-border",
  ignored: "text-muted-foreground bg-muted border-border",
  fixed: "text-tone-green bg-tone-green/10 border-tone-green/30",
};

type CandidateRow = AuditCandidate & { taskName: string };

type CodeLine = { number: number | null; text: string; highlight: boolean };

function SeverityPill({ severity }: { severity: string }) {
  const meta = SEVERITY_META[severity] ?? SEVERITY_META.info;
  return (
    <span className={cn("inline-flex shrink-0 rounded border px-1.5 py-0.5 text-[12px] font-medium", meta.cls)}>
      {meta.label}
    </span>
  );
}

function StatusPill({ status }: { status: string }) {
  return (
    <span
      className={cn(
        "inline-flex shrink-0 rounded border px-1.5 py-0.5 text-[12px] font-medium",
        STATUS_TONE[status] ?? STATUS_TONE.open,
      )}
    >
      {STATUS_LABEL[status] ?? status}
    </span>
  );
}

// 后端 snippet 大多是单行短文本（builtin 取命中行、semgrep 取规则消息），少数
// 编辑过的候选会带“123| 代码”这种带行号的多行块。兼容两种形态：命中行高亮，
// 单行 snippet 用 candidate.line 作为行号，视觉上对齐设计稿的“命中代码”块。
function buildCodeLines(snippet: string, hitLine: number): CodeLine[] {
  const raw = snippet.replace(/\r\n?/g, "\n").split("\n");
  const numbered = raw
    .map((text) => {
      const m = /^\s*(\d+)\s*[:|]\s?(.*)$/.exec(text);
      return m ? { number: Number(m[1]), text: m[2] } : { number: null, text };
    })
    .filter((ln) => ln.text.trim().length > 0);
  if (numbered.length === 0) return [];

  const numberedLines = numbered.filter((ln) => ln.number !== null);
  if (numberedLines.length === numbered.length && numberedLines.length > 1) {
    return numbered.map((ln) => ({ ...ln, highlight: ln.number === hitLine }));
  }
  return numbered.map((ln) => ({ ...ln, number: hitLine, highlight: true }));
}

function CodeSnippet({ snippet, line }: { snippet: string; line: number }) {
  const lines = React.useMemo(() => buildCodeLines(snippet, line), [snippet, line]);
  if (lines.length === 0) return null;
  return (
    <div className="flex flex-col gap-1.5">
      <h4 className="text-xs font-semibold">命中代码</h4>
      <div className="bg-muted/50 overflow-x-auto rounded-md border p-2 font-mono text-[12px] leading-relaxed">
        {lines.map((ln, i) => (
          <div
            key={`${ln.number}-${i}`}
            className={cn("flex whitespace-pre", ln.highlight && "bg-tone-red/10 text-tone-red")}
          >
            <span
              className={cn(
                "w-10 shrink-0 select-none pr-3 text-right",
                ln.highlight ? "text-tone-red" : "text-muted-foreground",
              )}
            >
              {ln.number ?? ""}
            </span>
            <span>{ln.text}</span>
          </div>
        ))}
      </div>
      <p className="text-muted-foreground text-[12px]">
        静态命中仅为候选，须核对数据流与防护后才有结论；源码位置本身不升格漏洞等级。
      </p>
    </div>
  );
}

function KV({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <span className="text-muted-foreground">{label}</span>
      <span className="min-w-0 break-all">{children}</span>
    </>
  );
}

/** S3 · 漏洞复核详情：选中候选的完整上下文 + 就地处置（不是抽屉，是同屏右栏）。 */
function CandidateDetail({
  candidate,
  busy,
  onTriage,
  onOpenTask,
}: {
  candidate: CandidateRow | null;
  busy: boolean;
  onTriage: (c: CandidateRow, status: string, note: string) => void;
  onOpenTask: (taskId: number) => void;
}) {
  const [note, setNote] = React.useState("");
  const [noteError, setNoteError] = React.useState("");

  // 切换候选时重置判定依据输入框；只在候选身份/依据变化时触发，不要跟随父级的行刷新。
  // biome-ignore lint/correctness/useExhaustiveDependencies: 故意只依赖候选身份与依据，避免本地编辑被无关重渲染清空
  React.useEffect(() => {
    setNote(candidate?.note ?? "");
    setNoteError("");
  }, [candidate?.id, candidate?.note]);

  if (!candidate) {
    return (
      <Card className="flex min-h-0 flex-col items-center justify-center gap-2.5 p-8 text-center">
        <FileSearch2 className="text-muted-foreground size-8" aria-hidden="true" />
        <p className="text-sm font-medium">从左侧选一条候选开始复核</p>
        <p className="text-muted-foreground max-w-sm text-xs">
          代码上下文、判定依据与结论按钮都在这里同屏完成；候选只是静态命中，结论由你下。
        </p>
      </Card>
    );
  }

  function decide(next: string) {
    if (!candidate) return;
    if (next === "confirmed" && note.trim() === "") {
      setNoteError("确认漏洞必须写判定依据");
      toast.error("确认漏洞必须写判定依据");
      return;
    }
    setNoteError("");
    onTriage(candidate, next, note.trim());
  }

  return (
    <Card className="flex min-h-0 flex-col gap-0 overflow-hidden py-0">
      <div className="flex flex-wrap items-center gap-2 border-b px-5 py-4">
        <SeverityPill severity={candidate.severity} />
        <StatusPill status={candidate.status} />
        {candidate.stale && (
          <Badge variant="outline" className="text-[12px]">
            本轮未复现
          </Badge>
        )}
        <span className="text-muted-foreground ml-auto font-mono text-xs break-all">
          {candidate.file}:{candidate.line}
        </span>
      </div>

      <ScrollArea className="min-h-0 flex-1">
        <div className="flex flex-col gap-4 p-5">
          <div>
            <h2 className="text-base font-semibold leading-snug">{candidate.title}</h2>
          </div>

          <div className="grid grid-cols-[80px_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-xs">
            <KV label="位置">
              <span className="font-mono">
                {candidate.file}:{candidate.line}
              </span>
            </KV>
            <KV label="规则">
              <span className="text-tone-violet font-mono">{candidate.rule_id}</span>
            </KV>
            <KV label="CWE">{candidate.cwe || "—"}</KV>
            <KV label="来源任务">
              <button
                type="button"
                className="text-primary hover:underline"
                onClick={() => onOpenTask(candidate.audit_task_id)}
                title="回到该任务的候选页"
              >
                {candidate.taskName} <ArrowUpRight className="inline size-3" aria-hidden="true" />
              </button>
            </KV>
            <KV label="首见时间">
              <span className="tabular-nums">{fmtStamp(candidate.first_seen_at)}</span>
            </KV>
            <KV label="后端">{candidate.backend}</KV>
          </div>

          {candidate.snippet && <CodeSnippet snippet={candidate.snippet} line={candidate.line} />}

          <div className="flex flex-col gap-1.5">
            <label htmlFor="triage-note" className="text-xs font-semibold">
              判定依据
            </label>
            <Textarea
              id="triage-note"
              value={note}
              onChange={(e) => {
                setNote(e.target.value);
                if (noteError) setNoteError("");
              }}
              rows={3}
              placeholder="数据流是否可达、有无净化/参数化、触发路径…"
              aria-invalid={noteError !== ""}
              className={cn("min-h-20 text-xs", noteError && "border-destructive")}
            />
            <span className={cn("text-[12px]", noteError ? "text-tone-red" : "text-muted-foreground")}>
              {noteError || "确认漏洞必须写依据；误报/已修复/忽略建议写明理由，便于报告回溯。"}
            </span>
          </div>
        </div>
      </ScrollArea>

      <div className="flex flex-wrap items-center gap-1.5 border-t px-5 py-3">
        <Button size="sm" disabled={busy} onClick={() => decide("confirmed")}>
          <ShieldAlert className="size-3" /> 确认漏洞
        </Button>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => decide("false_positive")}>
          <XCircle className="size-3" /> 误报
        </Button>
        <Button size="sm" variant="outline" disabled={busy} onClick={() => decide("fixed")}>
          <CheckCircle2 className="size-3" /> 已修复
        </Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => decide("ignored")}>
          忽略
        </Button>
      </div>
      <div className="text-muted-foreground border-t px-5 py-2 text-[12px]">
        纪律提示　确认必须写依据：数据流是否可达、有无净化/参数化、触发路径。源码位置本身不升格漏洞等级。
      </div>
    </Card>
  );
}

/** S3 · 漏洞复核：左候选列表 + 右详情同屏。useSearchParams 支持从任务页深链进来。 */
function AuditFindingsWorkspace() {
  const router = useRouter();
  const searchParams = useSearchParams();

  const [tasks, setTasks] = React.useState<AuditTask[]>([]);
  const [taskId, setTaskId] = React.useState<string>("all");
  const [rows, setRows] = React.useState<CandidateRow[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [search, setSearch] = React.useState("");
  const [severity, setSeverity] = React.useState("all");
  const [status, setStatus] = React.useState("open");
  const [selectedKey, setSelectedKey] = React.useState<string | null>(null);
  const [busyId, setBusyId] = React.useState<number | null>(null);

  // 深链只在首次加载时消费一次：进入后用户自己切换任务，不再被 URL 拉回。
  const deepLinkConsumed = React.useRef(false);
  React.useEffect(() => {
    if (deepLinkConsumed.current) return;
    const raw = searchParams.get("task");
    if (!raw) return;
    const id = Number(raw);
    if (!Number.isFinite(id) || id <= 0) return;
    deepLinkConsumed.current = true;
    setTaskId(String(id));
  }, [searchParams]);

  React.useEffect(() => {
    let live = true;
    api
      .auditTasks()
      .then((list) => {
        if (live) setTasks(list);
      })
      .catch(() => {
        /* 任务列表只用于筛选与命名，失败不影响候选加载 */
      });
    return () => {
      live = false;
    };
  }, []);

  // 快速切换筛选时会有多轮并发请求；用序号丢弃过期结果，避免旧条件覆盖新条件。
  const loadSeq = React.useRef(0);
  const load = React.useCallback(async () => {
    const seq = ++loadSeq.current;
    setLoading(true);
    try {
      const targets = taskId === "all" ? tasks : tasks.filter((t) => String(t.id) === taskId);
      const results = await Promise.all(
        targets.map(async (t) => {
          try {
            const r = await api.auditCandidates(t.id, {
              severity: severity === "all" ? undefined : severity,
              status: status === "all" ? undefined : status,
              q: search.trim() || undefined,
              limit: 500,
            });
            return r.candidates.map((c) => ({ ...c, taskName: t.name }));
          } catch {
            return [] as CandidateRow[];
          }
        }),
      );
      if (seq !== loadSeq.current) return;
      setRows(results.flat());
    } catch (e) {
      if (seq === loadSeq.current) toast.error(`漏洞加载失败：${(e as Error).message}`);
    } finally {
      if (seq === loadSeq.current) setLoading(false);
    }
  }, [tasks, taskId, severity, status, search]);

  React.useEffect(() => {
    // 等任务列表到位再查，否则“全部任务”会查出一个空集。
    if (tasks.length === 0 && taskId === "all") return;
    void load();
  }, [load, tasks.length, taskId]);

  const sorted = React.useMemo(() => {
    const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return [...rows].sort((a, b) => {
      const ra = rank[a.severity] ?? 9;
      const rb = rank[b.severity] ?? 9;
      if (ra !== rb) return ra - rb;
      if (a.taskName !== b.taskName) return a.taskName.localeCompare(b.taskName);
      if (a.file !== b.file) return a.file.localeCompare(b.file);
      return a.line - b.line;
    });
  }, [rows]);

  const counts = React.useMemo(() => {
    const by: Record<string, number> = {};
    for (const r of rows) by[r.severity] = (by[r.severity] ?? 0) + 1;
    return by;
  }, [rows]);

  const openCount = React.useMemo(() => rows.filter((r) => r.status === "open").length, [rows]);

  // 选中候选用 audit_task_id + id 做键；筛选切换后若它不在结果里，回落到第一条。
  const selected = React.useMemo(() => {
    if (sorted.length === 0) return null;
    return sorted.find((c) => `${c.audit_task_id}-${c.id}` === selectedKey) ?? sorted[0];
  }, [sorted, selectedKey]);

  const keyOf = (c: CandidateRow) => `${c.audit_task_id}-${c.id}`;

  // 就地处置：调后端改状态，同步更新本地行与右侧详情；写依据一并提交。
  async function triage(c: CandidateRow, next: string, note: string) {
    if (busyId !== null) return;
    setBusyId(c.id);
    try {
      const updated = await api.setAuditCandidateStatus(c.audit_task_id, c.id, next, note);
      const merge = (prev: CandidateRow): CandidateRow =>
        prev.id === c.id ? { ...prev, ...updated, taskName: prev.taskName, note: updated.note ?? note } : prev;
      setRows((prev) => prev.map(merge));
      toast.success(`已标记为「${STATUS_LABEL[next] ?? next}」`);
    } catch (e) {
      toast.error(`处置失败：${(e as Error).message}`);
    } finally {
      setBusyId(null);
    }
  }

  const quickFilters: Array<{ key: string; label: string; count: number; active: boolean; onClick: () => void }> = [
    {
      key: "all",
      label: "全部",
      count: sorted.length,
      active: severity === "all" && status === "all",
      onClick: () => {
        setSeverity("all");
        setStatus("all");
      },
    },
    {
      key: "open",
      label: "待复核",
      count: openCount,
      active: status === "open" && severity === "all",
      onClick: () => {
        setStatus(status === "open" ? "all" : "open");
        setSeverity("all");
      },
    },
    {
      key: "critical",
      label: "严重",
      count: counts.critical ?? 0,
      active: severity === "critical",
      onClick: () => setSeverity(severity === "critical" ? "all" : "critical"),
    },
    {
      key: "high",
      label: "高危",
      count: counts.high ?? 0,
      active: severity === "high",
      onClick: () => setSeverity(severity === "high" ? "all" : "high"),
    },
  ];

  return (
    <PageShell mode="fullHeight" className="gap-4 px-4 py-4 md:px-6 md:py-6">
      <PageHeader
        icon={<BugIcon />}
        title="漏洞复核"
        scope="审计作用域"
        description="左侧候选、右侧详情——代码上下文与判定依据同屏，结论就地落"
        actions={
          <>
            <span className="text-muted-foreground text-xs tabular-nums">{sorted.length} 条候选</span>
            <Button
              size="sm"
              variant="outline"
              onClick={() => setStatus("false_positive")}
              title="把状态筛选切到误报，便于批量处理"
            >
              批量标记误报
            </Button>
            <Button size="sm" onClick={() => router.push("/codeaudit/reports")}>
              生成报告 →
            </Button>
          </>
        }
      />

      <div className="grid min-h-0 flex-1 gap-3 lg:grid-cols-[380px_minmax(0,1fr)]">
        {/* 左栏：筛选 + 候选列表，固定宽度、独立滚动 */}
        <Card className="flex min-h-[480px] flex-1 flex-col gap-0 overflow-hidden py-0">
          <div className="flex flex-wrap items-center gap-1.5 border-b px-3 py-2.5">
            {quickFilters.map((f) => (
              <button
                key={f.key}
                type="button"
                onClick={f.onClick}
                aria-pressed={f.active}
                className={cn(
                  "rounded border border-border bg-card px-2 py-1 text-[12px] transition-colors hover:border-primary hover:bg-primary/10",
                  f.active && "border-primary/40 bg-primary/10 text-primary",
                )}
              >
                {f.label} <span className="tabular-nums opacity-70">{f.count}</span>
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1.5 border-b px-3 py-2">
            <InputGroup className="min-w-0 flex-1">
              <InputGroupInput
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索文件、规则、CWE…"
                aria-label="搜索漏洞"
                className="h-8 text-xs"
              />
              <InputGroupAddon>
                <SearchIcon aria-hidden="true" />
              </InputGroupAddon>
            </InputGroup>
            <Select value={taskId} onValueChange={setTaskId}>
              <SelectTrigger size="sm" className="w-32" aria-label="任务筛选">
                <SelectValue placeholder="任务" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部任务</SelectItem>
                {tasks.map((t) => (
                  <SelectItem key={t.id} value={String(t.id)}>
                    {t.name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select value={severity} onValueChange={setSeverity}>
              <SelectTrigger size="sm" className="w-28" aria-label="严重度筛选">
                <SelectValue placeholder="严重度" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部严重度</SelectItem>
                <SelectItem value="critical">严重</SelectItem>
                <SelectItem value="high">高危</SelectItem>
                <SelectItem value="medium">中危</SelectItem>
                <SelectItem value="low">低危</SelectItem>
                <SelectItem value="info">提示</SelectItem>
              </SelectContent>
            </Select>
            <Select value={status} onValueChange={setStatus}>
              <SelectTrigger size="sm" className="w-28" aria-label="状态筛选">
                <SelectValue placeholder="状态" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部状态</SelectItem>
                <SelectItem value="open">待复核</SelectItem>
                <SelectItem value="confirmed">已确认</SelectItem>
                <SelectItem value="false_positive">误报</SelectItem>
                <SelectItem value="fixed">已修复</SelectItem>
                <SelectItem value="ignored">已忽略</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <ScrollArea className="min-h-0 flex-1">
            {loading ? (
              <div className="text-muted-foreground py-12 text-center text-sm">加载中…</div>
            ) : sorted.length === 0 ? (
              <div className="flex flex-col items-center gap-2 px-4 py-12 text-center">
                <Code2 className="text-muted-foreground size-7" aria-hidden="true" />
                <p className="text-muted-foreground text-sm">
                  {tasks.length === 0 ? "还没有审计任务" : "没有匹配的候选"}
                </p>
                <p className="text-muted-foreground max-w-xs text-xs">
                  {tasks.length === 0 ? "先创建一个审计任务并扫描，命中会汇总到这里。" : "换个筛选条件再试。"}
                </p>
                {tasks.length === 0 && (
                  <Button size="sm" onClick={() => router.push("/codeaudit")}>
                    去建审计任务
                  </Button>
                )}
              </div>
            ) : (
              <ul>
                {sorted.map((c) => {
                  const key = keyOf(c);
                  const active = selected ? keyOf(selected) === key : false;
                  return (
                    <li key={key}>
                      <button
                        type="button"
                        onClick={() => setSelectedKey(key)}
                        aria-current={active ? "true" : undefined}
                        className={cn(
                          "flex w-full items-start gap-2.5 border-b border-border/60 px-3 py-2.5 text-left transition-colors hover:bg-accent/40",
                          active && "bg-primary/10",
                        )}
                      >
                        <SeverityPill severity={c.severity} />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5">
                            <span className="min-w-0 truncate font-mono text-xs">
                              {c.file}:{c.line}
                            </span>
                            {c.stale && <span className="text-muted-foreground shrink-0 text-[12px]">未复现</span>}
                          </div>
                          <div className="text-muted-foreground mt-0.5 line-clamp-1 text-xs">
                            {c.title} · <span className="font-mono text-[12px]">{c.rule_id}</span>
                          </div>
                        </div>
                        <StatusPill status={c.status} />
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </ScrollArea>
        </Card>

        {/* 右栏：选中候选详情，独立滚动 */}
        <div className="min-h-[480px] flex-1">
          <CandidateDetail
            candidate={selected}
            busy={busyId !== null}
            onTriage={(c, next, note) => void triage(c, next, note)}
            onOpenTask={(taskId) => router.push(`/codeaudit?task=${taskId}`)}
          />
        </div>
      </div>
    </PageShell>
  );
}

export default function AuditFindingsPage() {
  return (
    <Suspense fallback={<div className="text-muted-foreground py-16 text-center text-sm">加载中…</div>}>
      <AuditFindingsWorkspace />
    </Suspense>
  );
}
