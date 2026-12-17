"use client";

import * as React from "react";

import { useRouter, useSearchParams } from "next/navigation";

import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ClipboardList,
  Code2,
  Eye,
  FileSearch2,
  FileTextIcon,
  FolderOpen,
  Loader2,
  MoreHorizontalIcon,
  PencilIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ShieldAlert,
  Sparkles,
  Trash2Icon,
  XCircle,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { fmtDay, fmtStamp, fmtStampSec } from "@/lib/time";
import type { AuditCandidate, AuditCandidateStats, AuditScan, AuditScanProgress, AuditTask } from "@/lib/types";
import { cn } from "@/lib/utils";

import { AuditThread } from "./audit-thread";
import { CandidateEditor } from "./candidate-editor";
import { TaskReportTab } from "./task-report-tab";

const STATUS_META: Record<AuditTask["status"], { label: string; cls: string }> = {
  draft: { label: "未扫描", cls: "text-muted-foreground bg-muted border-border" },
  running: { label: "扫描中", cls: "text-tone-blue bg-tone-blue/10 border-tone-blue/30" },
  done: { label: "已扫描", cls: "text-tone-green bg-tone-green/10 border-tone-green/30" },
  failed: { label: "失败", cls: "text-tone-red bg-tone-red/10 border-tone-red/30" },
};

const SEVERITY_META: Record<string, { label: string; cls: string; dot: string }> = {
  critical: { label: "严重", cls: "text-tone-red bg-tone-red/10 border-tone-red/30", dot: "bg-tone-red" },
  high: { label: "高危", cls: "text-tone-red bg-tone-red/10 border-tone-red/30", dot: "bg-tone-red" },
  medium: { label: "中危", cls: "text-tone-amber bg-tone-amber/10 border-tone-amber/30", dot: "bg-tone-amber" },
  low: { label: "低危", cls: "text-tone-blue bg-tone-blue/10 border-tone-blue/30", dot: "bg-tone-blue" },
  info: { label: "提示", cls: "text-muted-foreground bg-muted border-border", dot: "bg-muted-foreground" },
};

const CANDIDATE_STATUS_META: Record<string, { label: string; cls: string }> = {
  open: { label: "待复核", cls: "text-muted-foreground border-border" },
  confirmed: { label: "已确认", cls: "text-tone-red border-tone-red/40" },
  false_positive: { label: "误报", cls: "text-tone-green border-tone-green/40" },
  ignored: { label: "已忽略", cls: "text-muted-foreground border-border" },
  fixed: { label: "已修复", cls: "text-tone-blue border-tone-blue/40" },
};

function StatusPill({ status }: { status: AuditTask["status"] }) {
  const meta = STATUS_META[status] ?? STATUS_META.draft;
  return (
    <span className={cn("inline-flex shrink-0 rounded border px-1.5 py-0.5 text-[12px] font-medium", meta.cls)}>
      {meta.label}
    </span>
  );
}

function SeverityPill({ severity }: { severity: string }) {
  const meta = SEVERITY_META[severity] ?? SEVERITY_META.info;
  return (
    <span className={cn("inline-flex shrink-0 rounded border px-1.5 py-0.5 text-[12px] font-medium", meta.cls)}>
      {meta.label}
    </span>
  );
}

// 新建 / 编辑任务表单。
function TaskFormDialog({
  open,
  onOpenChange,
  initial,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  initial?: AuditTask | null;
  onSaved: (task: AuditTask) => void;
}) {
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [path, setPath] = React.useState("");
  const [exclude, setExclude] = React.useState("");
  const [backend, setBackend] = React.useState<"builtin" | "semgrep">("builtin");
  const [saving, setSaving] = React.useState(false);
  const [probing, setProbing] = React.useState(false);
  const [probe, setProbe] = React.useState<{ ok: boolean; msg: string } | null>(null);

  React.useEffect(() => {
    if (!open) return;
    setName(initial?.name ?? "");
    setDescription(initial?.description ?? "");
    setPath(initial?.source_path ?? "");
    setExclude(initial?.exclude_dirs ?? "");
    setBackend(initial?.backend ?? "builtin");
    setProbe(null);
  }, [open, initial]);

  async function checkPath() {
    if (!path.trim()) return;
    setProbing(true);
    setProbe(null);
    try {
      const r = await api.probeAuditPath(path.trim());
      setProbe(r.ok ? { ok: true, msg: "路径可读，可作为审计范围" } : { ok: false, msg: r.error ?? "路径不可用" });
    } catch (e) {
      setProbe({ ok: false, msg: (e as Error).message });
    } finally {
      setProbing(false);
    }
  }

  async function submit() {
    if (!name.trim() || !path.trim() || saving) return;
    setSaving(true);
    try {
      const payload = {
        name: name.trim(),
        description: description.trim(),
        source_path: path.trim(),
        backend,
        exclude_dirs: exclude.trim(),
      };
      const saved = initial ? await api.updateAuditTask(initial.id, payload) : await api.createAuditTask(payload);
      toast.success(initial ? "任务已更新" : "审计任务已创建");
      onSaved(saved);
      onOpenChange(false);
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl">
        <DialogHeader>
          <DialogTitle>{initial ? "编辑审计任务" : "新建审计任务"}</DialogTitle>
          <DialogDescription>
            {initial
              ? "改路径或后端会影响下一次扫描；已落库的候选保留，不会因改配置消失。"
              : "填写审计说明与源码路径。路径即本次审计范围，无需另外登记。"}
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-3.5">
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="at-name" className="text-xs">
              任务名称
            </Label>
            <Input
              id="at-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="例如：订单服务 越权与注入审计"
              className="text-sm"
            />
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="at-desc" className="text-xs">
              审计说明
            </Label>
            <textarea
              id="at-desc"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              rows={4}
              placeholder="关注点、业务背景、已知风险、想重点看什么…"
              className="border-input bg-background focus-visible:ring-ring min-h-20 resize-y rounded-md border px-3 py-2 text-sm outline-none focus-visible:ring-1"
            />
            <p className="text-muted-foreground text-[12px]">
              这段说明会作为审计对话的上下文，写清业务背景能让复核判断更准。
            </p>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="at-path" className="text-xs">
              源码路径
            </Label>
            <div className="flex gap-2">
              <Input
                id="at-path"
                value={path}
                onChange={(e) => {
                  setPath(e.target.value);
                  setProbe(null);
                }}
                placeholder="/srv/repos/order-service"
                className="font-mono text-xs"
              />
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => void checkPath()}
                disabled={probing || !path.trim()}
              >
                {probing ? <Loader2 className="size-3.5 animate-spin" /> : "校验"}
              </Button>
            </div>
            {probe && (
              <p className={cn("text-[12px]", probe.ok ? "text-tone-green" : "text-destructive")}>
                {probe.ok ? <CheckCircle2 className="mr-1 inline size-3" /> : null}
                {probe.msg}
              </p>
            )}
            <p className="text-muted-foreground text-[12px]">
              服务器上的绝对路径。必须是真实可读目录，符号链接逃逸会被拒绝。
            </p>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="at-exclude" className="text-xs">
              排除目录（可选）
            </Label>
            <Input
              id="at-exclude"
              value={exclude}
              onChange={(e) => setExclude(e.target.value)}
              placeholder="data, testdata, fixtures, third_party"
              className="font-mono text-xs"
            />
            <p className="text-muted-foreground text-[12px]">
              相对源码根的目录，逗号分隔。运行时产物、测试夹具、依赖副本不该进扫描——
              它们不是要审计的代码，只会用无关命中淹没真正的问题。
            </p>
          </div>
          <div className="flex items-start justify-between gap-3">
            <div className="flex flex-col gap-0.5">
              <Label className="text-xs">扫描后端</Label>
              <p className="text-muted-foreground text-[12px]">
                内置规则：正则，快，零依赖。Semgrep：AST 规则，跨文件更准，需要容器与镜像。
              </p>
            </div>
            <Select value={backend} onValueChange={(v) => setBackend(v === "semgrep" ? "semgrep" : "builtin")}>
              <SelectTrigger className="w-40 shrink-0 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="builtin">内置规则</SelectItem>
                <SelectItem value="semgrep">Semgrep</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>
        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={saving}>
            取消
          </Button>
          <Button onClick={() => void submit()} disabled={saving || !name.trim() || !path.trim()}>
            {saving ? <Loader2 className="size-3.5 animate-spin" /> : null}
            {initial ? "保存" : "创建"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// 扫描摘要条：把"这一轮扫了什么、结果如何"压成一行，不占地方。
function ScanSummary({ scan }: { scan: AuditScan | null }) {
  if (!scan) {
    return (
      <div className="text-muted-foreground bg-muted/30 rounded-md border px-3 py-2 text-xs">
        还没有扫描记录。点「扫描」跑一轮确定性静态分析，结果直接落库。
      </div>
    );
  }
  const failed = scan.status === "failed" || !!scan.error;
  return (
    <div
      className={cn(
        "flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border px-3 py-2 text-xs",
        failed ? "border-destructive/40 bg-destructive/5" : "bg-muted/30",
      )}
    >
      {failed ? (
        <AlertTriangle className="text-destructive size-3.5 shrink-0" />
      ) : (
        <CheckCircle2 className="text-tone-green size-3.5 shrink-0" />
      )}
      <span className="font-medium">{failed ? "扫描失败" : `本轮命中 ${scan.unique_count} 条`}</span>
      {!failed && (
        <>
          <span className="text-muted-foreground">
            新增 <span className="text-foreground tabular-nums">{scan.new_count}</span>
          </span>
          <span className="text-muted-foreground">
            本轮未复现 <span className="text-foreground tabular-nums">{scan.resolved_count}</span>
          </span>
          {scan.skipped > 0 && <span className="text-muted-foreground">跳过 {scan.skipped} 个文件</span>}
          {scan.truncated && <span className="text-tone-amber">结果已截断</span>}
        </>
      )}
      <span className="text-muted-foreground">{scan.backend === "semgrep" ? "Semgrep" : "内置规则"}</span>
      {scan.finished_at && (
        <span className="text-muted-foreground ml-auto tabular-nums">{fmtStampSec(scan.finished_at)}</span>
      )}
      {failed && scan.error && (
        <p className="text-destructive w-full break-words font-mono text-[12px]">{scan.error}</p>
      )}
      {!failed && scan.note && <p className="text-muted-foreground w-full text-[12px]">{scan.note}</p>}
    </div>
  );
}

// 扫描进度面板：异步扫描期间显示的实时进度。phase 决定文案，percent 决定进度条。
function ScanProgressPanel({ progress }: { progress: AuditScanProgress }) {
  const labels: Record<string, string> = {
    preparing: "准备扫描…",
    scanning: "正在扫描源码…",
    finalizing: "汇总命中、落库…",
    done: "扫描完成",
    failed: "扫描失败",
  };
  const failed = progress.phase === "failed";
  return (
    <div
      className={cn(
        "rounded-md border px-3 py-2.5 text-xs",
        failed ? "border-destructive/40 bg-destructive/5" : "bg-muted/30",
      )}
    >
      <div className="mb-2 flex items-center gap-2">
        {failed ? (
          <AlertTriangle className="text-destructive size-3.5 shrink-0" />
        ) : (
          <Loader2 className="text-tone-blue size-3.5 shrink-0 animate-spin" />
        )}
        <span className="font-medium">{labels[progress.phase] ?? "扫描中…"}</span>
        {progress.total > 0 && (
          <span className="text-muted-foreground ml-auto tabular-nums">
            {progress.processed}/{progress.total} 文件 · {progress.percent}%
          </span>
        )}
      </div>
      <Progress value={progress.percent} className="h-1.5" />
      <div className="text-muted-foreground mt-1.5 flex items-center justify-between gap-2 font-mono text-[12px]">
        <span className="min-w-0 truncate" title={progress.current_file}>
          {progress.current_file || "枚举源码文件…"}
        </span>
        <span className="shrink-0 tabular-nums">命中 {progress.findings}</span>
      </div>
      {failed && progress.error && (
        <p className="text-destructive mt-1.5 break-words font-mono text-[12px]">{progress.error}</p>
      )}
    </div>
  );
}

// 进度看板：设计稿 S2 的主视图——大进度条 + 四个实时统计卡。
// 扫描中用 progress 的瞬时值，扫完用 latest + stats 的落库值，两者无缝切换。
function ProgressDashboard({
  task,
  progress,
  latest,
  stats,
  scanning,
}: {
  task: AuditTask;
  progress: AuditScanProgress | null;
  latest: AuditScan | null;
  stats: AuditCandidateStats | null;
  scanning: boolean;
}) {
  const active = scanning && progress;
  const percent = active ? progress.percent : latest ? 100 : 0;
  const processed = active ? progress.processed : (latest?.total ?? 0);
  const total = active ? progress.total : (latest?.total ?? 0);
  const currentFile = active ? progress.current_file : "";
  const phaseLabel = active
    ? ({
        preparing: "准备扫描…",
        scanning: "正在扫描源码",
        finalizing: "汇总命中、落库…",
        done: "扫描完成",
        failed: "扫描失败",
      }[progress.phase] ?? "扫描中")
    : latest
      ? latest.status === "failed"
        ? "上次扫描失败"
        : "上次扫描完成"
      : "尚未扫描";

  const bySev = (active ? undefined : latest?.by_severity) ?? stats?.by_severity ?? {};
  const highCount = (bySev.critical ?? 0) + (bySev.high ?? 0);
  const midCount = bySev.medium ?? 0;
  const findings = active ? progress.findings : (latest?.unique_count ?? 0);
  const open = stats?.open ?? task.finding_count;
  const failed = active && progress.phase === "failed";

  return (
    <div className="bg-card rounded-lg border px-4 py-3.5">
      <div className="flex items-center gap-2 text-sm">
        <span
          className={cn(
            "inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[12px] font-medium",
            failed
              ? "border-destructive/40 bg-destructive/10 text-destructive"
              : active
                ? "border-tone-blue/30 bg-tone-blue/10 text-tone-blue"
                : "border-border bg-muted text-muted-foreground",
          )}
        >
          <span className="size-1.5 rounded-full bg-current" />
          {phaseLabel}
        </span>
        <span className="font-semibold">{task.name}</span>
      </div>
      <div className="text-muted-foreground mt-1 font-mono text-[12px]">
        {task.source_path} · {task.backend === "semgrep" ? "Semgrep" : "内置规则"}
      </div>

      <div className="mt-3 flex items-baseline gap-2">
        <span className="text-2xl font-semibold tabular-nums">{percent}%</span>
        <span className="text-muted-foreground text-xs">{phaseLabel}</span>
      </div>
      <Progress value={percent} className="mt-2 h-2" />
      <div className="text-muted-foreground mt-1.5 flex items-center justify-between gap-2 font-mono text-[12px]">
        <span className="min-w-0 truncate" title={currentFile}>
          {currentFile ? `▸ 当前文件 ${currentFile}` : total > 0 ? `共 ${total} 个源码文件` : "枚举源码文件…"}
        </span>
        <span className="shrink-0 tabular-nums">
          {processed}
          {total > 0 ? ` / ${total}` : ""}
        </span>
      </div>
      {failed && progress?.error && (
        <p className="text-destructive mt-2 break-words font-mono text-[12px]">{progress.error}</p>
      )}

      <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        <StatCard value={highCount} label="严重 / 高危" tone="text-tone-red" />
        <StatCard value={midCount} label="中危" tone="text-tone-amber" />
        <StatCard value={findings} label="本轮命中" />
        <StatCard value={open} label="待复核" tone="text-tone-blue" />
      </div>
    </div>
  );
}

function StatCard({ value, label, tone }: { value: number; label: string; tone?: string }) {
  return (
    <div className="bg-card2 rounded-lg border px-3 py-2.5">
      <div className={cn("text-xl font-semibold tabular-nums", tone ?? "text-foreground")}>{value}</div>
      <div className="text-muted-foreground mt-0.5 text-[12px]">{label}</div>
    </div>
  );
}

// 候选行：位置、规则、严重度、处置状态。
function CandidateRow({
  candidate,
  onTriage,
  onEdit,
  onDelete,
  busy,
}: {
  candidate: AuditCandidate;
  onTriage: (c: AuditCandidate, status: string) => void;
  onEdit: (c: AuditCandidate) => void;
  onDelete: (c: AuditCandidate) => void;
  busy: boolean;
}) {
  const [open, setOpen] = React.useState(false);
  const st = CANDIDATE_STATUS_META[candidate.status] ?? CANDIDATE_STATUS_META.open;
  return (
    <div className={cn("px-3 py-2.5 transition-colors", candidate.stale && "opacity-60")}>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="hover:bg-accent/30 -mx-1 flex w-full min-w-0 items-start gap-2 rounded px-1 py-0.5 text-left"
      >
        <SeverityPill severity={candidate.severity} />
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
            <span className="min-w-0 truncate font-mono text-xs">
              {candidate.file}:{candidate.line}
            </span>
            {candidate.stale && <span className="text-muted-foreground shrink-0 text-[12px]">本轮未复现</span>}
          </div>
          <p className="text-muted-foreground mt-0.5 line-clamp-1 text-xs">{candidate.title}</p>
        </div>
        <span className={cn("shrink-0 rounded border px-1.5 py-0.5 text-[12px] font-medium", st.cls)}>{st.label}</span>
      </button>

      {open && (
        <div className="mt-2 flex flex-col gap-2 border-l-2 pl-3">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[12px]">
            <span className="text-tone-violet">{candidate.rule_id}</span>
            {candidate.cwe && <span className="text-muted-foreground">{candidate.cwe}</span>}
            <span className="text-muted-foreground">fp {candidate.fingerprint}</span>
          </div>
          {candidate.snippet && (
            <pre className="bg-muted/50 overflow-x-auto rounded border p-2 font-mono text-[12px] whitespace-pre-wrap">
              {candidate.snippet}
            </pre>
          )}
          {candidate.note && (
            <div className="bg-muted/30 rounded border px-2 py-1.5 text-[12px]">
              <span className="text-muted-foreground">判定依据：</span>
              {candidate.note}
            </div>
          )}
          <div className="flex flex-wrap items-center gap-1.5">
            {candidate.status !== "confirmed" && (
              <Button size="sm" variant="outline" disabled={busy} onClick={() => onTriage(candidate, "confirmed")}>
                <ShieldAlert className="size-3" /> 确认
              </Button>
            )}
            {candidate.status !== "false_positive" && (
              <Button size="sm" variant="outline" disabled={busy} onClick={() => onTriage(candidate, "false_positive")}>
                <XCircle className="size-3" /> 误报
              </Button>
            )}
            {candidate.status !== "fixed" && (
              <Button size="sm" variant="outline" disabled={busy} onClick={() => onTriage(candidate, "fixed")}>
                <CheckCircle2 className="size-3" /> 已修复
              </Button>
            )}
            {candidate.status !== "ignored" && (
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => onTriage(candidate, "ignored")}>
                <Eye className="size-3" /> 忽略
              </Button>
            )}
            {candidate.status !== "open" && (
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => onTriage(candidate, "open")}>
                重开
              </Button>
            )}
            <span className="mx-1 h-4 w-px bg-border" />
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => onEdit(candidate)}>
              <PencilIcon className="size-3" /> 编辑
            </Button>
            <Button
              size="sm"
              variant="ghost"
              className="text-destructive hover:text-destructive"
              disabled={busy}
              onClick={() => onDelete(candidate)}
            >
              <Trash2Icon className="size-3" /> 删除
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

// 候选面板：筛选 + 列表。
function CandidatesPanel({
  taskId,
  refreshKey,
  onChanged,
}: {
  taskId: number;
  refreshKey: number;
  onChanged: () => void;
}) {
  const router = useRouter();
  const [candidates, setCandidates] = React.useState<AuditCandidate[]>([]);
  const [stats, setStats] = React.useState<AuditCandidateStats | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [severity, setSeverity] = React.useState("all");
  const [status, setStatus] = React.useState("all");
  const [search, setSearch] = React.useState("");
  const [busyId, setBusyId] = React.useState<number | null>(null);
  const [editorOpen, setEditorOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<AuditCandidate | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<AuditCandidate | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.auditCandidates(taskId, {
        severity: severity === "all" ? undefined : severity,
        status: status === "all" ? undefined : status,
        q: search.trim() || undefined,
        limit: 500,
      });
      setCandidates(r.candidates);
      setStats(r.stats);
    } catch (e) {
      toast.error(`候选加载失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, [taskId, severity, status, search]);

  // refreshKey 是外部显式刷新信号；load 已覆盖筛选条件，两者都要作为重跑触发保留。
  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey 是手动刷新触发器，必须保留
  React.useEffect(() => {
    void load();
  }, [load, refreshKey]);

  async function triage(c: AuditCandidate, next: string) {
    if (busyId !== null) return;
    setBusyId(c.id);
    try {
      await api.setAuditCandidateStatus(taskId, c.id, next);
      setCandidates((prev) =>
        prev.map((x) => (x.id === c.id ? { ...x, status: next as AuditCandidate["status"] } : x)),
      );
      onChanged();
    } catch (e) {
      toast.error(`处置失败：${(e as Error).message}`);
    } finally {
      setBusyId(null);
    }
  }

  async function removeCandidate() {
    if (!deleteTarget || busyId !== null) return;
    setBusyId(deleteTarget.id);
    try {
      await api.deleteAuditCandidate(taskId, deleteTarget.id);
      setCandidates((prev) => prev.filter((x) => x.id !== deleteTarget.id));
      setDeleteTarget(null);
      onChanged();
      toast.success("候选已删除");
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-2">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <div className="relative min-w-0 flex-1">
          <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索文件、规则、CWE…"
            className="h-8 pl-8 text-xs"
          />
        </div>
        <Select value={severity} onValueChange={setSeverity}>
          <SelectTrigger className="h-8 w-24 text-xs">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部严重度</SelectItem>
            <SelectItem value="critical">严重</SelectItem>
            <SelectItem value="high">高危</SelectItem>
            <SelectItem value="medium">中危</SelectItem>
            <SelectItem value="low">低危</SelectItem>
          </SelectContent>
        </Select>
        <Select value={status} onValueChange={setStatus}>
          <SelectTrigger className="h-8 w-24 text-xs">
            <SelectValue />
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
        <Button size="icon-sm" variant="ghost" onClick={() => void load()} title="刷新">
          <RefreshCwIcon className="size-3.5" />
        </Button>
        <Button
          size="sm"
          variant="outline"
          onClick={() => router.push(`/codeaudit/findings?task=${taskId}`)}
          title="到漏洞复核页分栏查看"
        >
          <FileSearch2 className="size-3.5" /> 漏洞复核
        </Button>
        <Button
          size="sm"
          onClick={() => {
            setEditing(null);
            setEditorOpen(true);
          }}
        >
          <PlusIcon /> 新增候选
        </Button>
      </div>

      {stats && stats.total > 0 && (
        <div className="text-muted-foreground flex flex-wrap items-center gap-x-3 text-[12px] tabular-nums">
          <span>
            待复核 <span className="text-foreground font-medium">{stats.open}</span>
          </span>
          <span>共 {stats.total}</span>
          {Object.entries(stats.by_severity)
            .filter(([, n]) => n > 0)
            .map(([sev, n]) => (
              <span key={sev} className="inline-flex items-center gap-1">
                <span className={cn("size-1.5 rounded-full", SEVERITY_META[sev]?.dot ?? "bg-muted-foreground")} />
                {SEVERITY_META[sev]?.label ?? sev} {n}
              </span>
            ))}
        </div>
      )}

      <div className="bg-card min-h-0 flex-1 overflow-hidden rounded-md border">
        <ScrollArea className="h-full [&_[data-slot=scroll-area-viewport]>div]:block!">
          {loading ? (
            <div className="text-muted-foreground py-12 text-center text-sm">加载中…</div>
          ) : candidates.length === 0 ? (
            <div className="flex flex-col items-center gap-2 py-12 text-center">
              <Code2 className="text-muted-foreground size-7" />
              <p className="text-muted-foreground text-sm">
                {search || severity !== "all" || status !== "all" ? "没有匹配的候选" : "还没有候选"}
              </p>
              <p className="text-muted-foreground max-w-xs text-xs">
                {search || severity !== "all" || status !== "all"
                  ? "试试放宽筛选条件。"
                  : "点「扫描」跑一轮静态分析，命中会落在这里。"}
              </p>
            </div>
          ) : (
            <div className="divide-border divide-y">
              {candidates.map((c) => (
                <CandidateRow
                  key={c.id}
                  candidate={c}
                  onTriage={(x, s) => void triage(x, s)}
                  onEdit={(x) => {
                    setEditing(x);
                    setEditorOpen(true);
                  }}
                  onDelete={setDeleteTarget}
                  busy={busyId === c.id}
                />
              ))}
            </div>
          )}
        </ScrollArea>
      </div>

      <CandidateEditor
        open={editorOpen}
        onOpenChange={setEditorOpen}
        taskId={taskId}
        initial={editing}
        onSaved={() => {
          void load();
          onChanged();
        }}
      />
      <AlertDialog open={deleteTarget !== null} onOpenChange={(v) => !v && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除候选？</AlertDialogTitle>
            <AlertDialogDescription>
              将删除「{deleteTarget?.file}:{deleteTarget?.line}」这条候选，此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void removeCandidate()}>删除</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

// 任务详情：头部（元信息 + 扫描按钮）+ 三个页签。
function TaskDetail({
  task,
  onBack,
  onEdit,
  onRefresh,
  onDelete,
}: {
  task: AuditTask;
  onBack: () => void;
  onEdit: () => void;
  onRefresh: () => void;
  onDelete: () => void;
}) {
  const [latest, setLatest] = React.useState<AuditScan | null>(null);
  const [stats, setStats] = React.useState<AuditCandidateStats | null>(null);
  const [scanning, setScanning] = React.useState(false);
  const [progress, setProgress] = React.useState<AuditScanProgress | null>(null);
  const [refreshKey, setRefreshKey] = React.useState(0);
  const [tab, setTab] = React.useState("candidates");
  const pollTimer = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadScan = React.useCallback(async () => {
    try {
      const r = await api.auditTaskDetail(task.id);
      setLatest(r.latest_scan);
      setStats(r.stats);
    } catch {
      /* 扫描摘要不是关键路径 */
    }
  }, [task.id]);

  React.useEffect(() => {
    void loadScan();
    return () => {
      if (pollTimer.current) clearTimeout(pollTimer.current);
    };
  }, [loadScan]);

  // 轮询进度直到终态。done/failed 到达后刷新扫描摘要与候选列表。
  const pollProgress = React.useCallback(
    async (scanID: number) => {
      try {
        const r = await api.auditScanProgress(task.id);
        const p = r.progress;
        if (p) setProgress(p);
        if (p && p.phase === "done") {
          setScanning(false);
          void loadScan();
          setRefreshKey((k) => k + 1);
          onRefresh();
          toast.success("扫描完成，候选已更新");
          return;
        }
        if (p && p.phase === "failed") {
          setScanning(false);
          void loadScan();
          onRefresh();
          toast.error(`扫描失败：${p.error || "未知原因"}`);
          return;
        }
        // 后端还没建好进度条目（极短空窗）或仍在推进：继续轮询。
        pollTimer.current = setTimeout(() => void pollProgress(scanID), 600);
      } catch (e) {
        setScanning(false);
        toast.error(`进度查询失败：${(e as Error).message}`);
      }
    },
    [task.id, loadScan, onRefresh],
  );

  async function runScan() {
    if (scanning) return;
    setScanning(true);
    setProgress(null);
    try {
      const r = await api.runAuditScan(task.id);
      if (!r.accepted) throw new Error("扫描未被接受");
      // 立即拉一次进度，然后进入轮询。
      pollTimer.current = setTimeout(() => void pollProgress(r.scan_id), 150);
    } catch (e) {
      setScanning(false);
      toast.error(`扫描启动失败：${(e as Error).message}`);
    }
  }

  return (
    <div className="flex h-full min-w-0 flex-col gap-3">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <Button variant="ghost" size="sm" onClick={onBack}>
          <ArrowLeft className="size-4" />
          返回
        </Button>
        <StatusPill status={task.status} />
        <span className="min-w-0 truncate text-sm font-semibold">{task.name}</span>
        <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[12px]">
          {task.backend === "semgrep" ? "Semgrep" : "内置规则"}
        </Badge>
        <div className="ml-auto flex shrink-0 items-center gap-1.5">
          <Button size="sm" variant="ghost" onClick={onEdit}>
            <PencilIcon className="size-3.5" /> 编辑
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="text-destructive hover:text-destructive"
            onClick={onDelete}
            title="删除任务"
          >
            <Trash2Icon className="size-3.5" />
          </Button>
          <Button size="sm" onClick={() => void runScan()} disabled={scanning}>
            {scanning ? <Loader2 className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
            {scanning ? "扫描中…" : "扫描"}
          </Button>
        </div>
      </div>

      <div className="text-muted-foreground flex min-w-0 items-center gap-1.5 font-mono text-[12px]">
        <FolderOpen className="size-3 shrink-0" />
        <span className="min-w-0 truncate" title={task.source_path}>
          {task.source_path}
        </span>
      </div>

      <ProgressDashboard task={task} progress={progress} latest={latest} stats={stats} scanning={scanning} />

      <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-1 flex-col gap-2">
        <TabsList className="w-fit">
          <TabsTrigger value="candidates" className="text-xs">
            候选
            {task.finding_count > 0 && (
              <Badge variant="secondary" className="ml-1 px-1 py-0 text-[12px] tabular-nums">
                {task.finding_count}
              </Badge>
            )}
          </TabsTrigger>
          <TabsTrigger value="reports" className="text-xs">
            <FileTextIcon className="mr-1 size-3.5" />
            报告
          </TabsTrigger>
          <TabsTrigger value="chat" className="text-xs">
            复核对话
          </TabsTrigger>
          <TabsTrigger value="brief" className="text-xs">
            说明
          </TabsTrigger>
        </TabsList>

        <TabsContent value="candidates" className="flex min-h-0 flex-1 flex-col">
          <CandidatesPanel taskId={task.id} refreshKey={refreshKey} onChanged={onRefresh} />
        </TabsContent>

        <TabsContent value="reports" className="min-h-0 flex-1">
          <TaskReportTab taskId={task.id} taskName={task.name} onChanged={onRefresh} />
        </TabsContent>

        <TabsContent value="chat" className="min-h-0 flex-1">
          <div className="bg-card flex h-full min-h-0 flex-col overflow-hidden rounded-md border">
            {task.conversation_id ? (
              <AuditThread conversationId={task.conversation_id} onConvUpdated={onRefresh} />
            ) : (
              <div className="text-muted-foreground flex h-full flex-col items-center justify-center gap-2 text-sm">
                <p>该任务尚未绑定复核会话</p>
                <p className="max-w-sm text-center text-xs">
                  扫描不需要会话。复核对话用于把候选放回业务上下文判断真假——没有会话时， 候选仍可在此页直接处置。
                </p>
              </div>
            )}
          </div>
        </TabsContent>

        <TabsContent value="brief" className="min-h-0 flex-1">
          <ScrollArea className="bg-card h-full rounded-md border">
            <div className="flex flex-col gap-3 p-4">
              <div>
                <h3 className="mb-1 text-xs font-semibold">审计说明</h3>
                <p className="text-muted-foreground text-xs leading-relaxed whitespace-pre-wrap">
                  {task.description || "（未填写）"}
                </p>
              </div>
              <div>
                <h3 className="mb-1 text-xs font-semibold">扫描配置</h3>
                <dl className="text-muted-foreground grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[12px]">
                  <dt>后端</dt>
                  <dd>{task.backend === "semgrep" ? "Semgrep（容器化，AST 规则）" : "内置规则（正则，零依赖）"}</dd>
                  <dt>源码路径</dt>
                  <dd className="font-mono break-all">{task.source_path}</dd>
                  <dt>排除目录</dt>
                  <dd className="font-mono break-all">{task.exclude_dirs || "（不排除）"}</dd>
                  <dt>创建时间</dt>
                  <dd>{fmtStamp(task.created_at)}</dd>
                  {task.last_run_at && (
                    <>
                      <dt>上次扫描</dt>
                      <dd>{fmtStamp(task.last_run_at)}</dd>
                    </>
                  )}
                </dl>
              </div>
            </div>
          </ScrollArea>
        </TabsContent>
      </Tabs>
    </div>
  );
}

// 左侧任务列表（设计稿 S2 常驻左栏）。选中态由外层控制，行点击回传 id。
function TaskListPanel({
  rows,
  loading,
  query,
  selectedId,
  onSelect,
  onCreate,
  search,
  onSearch,
}: {
  rows: AuditTask[];
  loading: boolean;
  query: string;
  selectedId: number | null;
  onSelect: (id: number) => void;
  onCreate: () => void;
  search: string;
  onSearch: (v: string) => void;
}) {
  return (
    <div className="bg-card flex min-h-0 w-full flex-col overflow-hidden rounded-lg border lg:w-96">
      <div className="flex items-center gap-2 border-b px-3 py-2.5">
        <ClipboardList className="text-primary size-4" />
        <span className="text-sm font-semibold">审计任务</span>
        <span className="text-muted-foreground ml-auto text-[12px] tabular-nums">{rows.length}</span>
        <Button size="sm" onClick={onCreate} title="新建审计任务">
          <PlusIcon className="size-3.5" />
        </Button>
      </div>
      <div className="border-b px-3 py-2">
        <InputGroup>
          <InputGroupInput
            type="search"
            value={search}
            onChange={(e) => onSearch(e.target.value)}
            placeholder="搜索任务…"
            aria-label="搜索审计任务"
          />
          <InputGroupAddon>
            <SearchIcon aria-hidden="true" />
          </InputGroupAddon>
        </InputGroup>
      </div>
      <ScrollArea className="min-h-0 flex-1">
        {loading ? (
          <div className="text-muted-foreground py-12 text-center text-sm">加载中…</div>
        ) : rows.length === 0 ? (
          <div className="flex flex-col items-center gap-2 py-12 text-center">
            <Code2 className="text-muted-foreground size-7" />
            <p className="text-muted-foreground text-sm">{query ? "没有匹配的任务" : "还没有审计任务"}</p>
            {!query && (
              <Button size="sm" onClick={onCreate}>
                <PlusIcon className="size-3.5" /> 新建任务
              </Button>
            )}
          </div>
        ) : (
          <div className="divide-border divide-y">
            {rows.map((t) => {
              const meta = STATUS_META[t.status] ?? STATUS_META.draft;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => onSelect(t.id)}
                  className={cn(
                    "hover:bg-accent/30 w-full px-3 py-3 text-left transition-colors",
                    selectedId === t.id && "bg-primary/10",
                  )}
                >
                  <div className="flex items-center gap-2">
                    <span className="min-w-0 truncate text-sm font-medium">{t.name}</span>
                    <span className={cn("ml-auto shrink-0 rounded border px-1.5 py-0.5 text-[12px]", meta.cls)}>
                      {meta.label}
                    </span>
                  </div>
                  {t.description && <p className="text-muted-foreground mt-1 line-clamp-1 text-xs">{t.description}</p>}
                  <div className="text-muted-foreground mt-1.5 flex items-center gap-1 font-mono text-[12px]">
                    <FolderOpen className="size-3 shrink-0" />
                    <span className="min-w-0 truncate">{t.source_path}</span>
                  </div>
                  <div className="text-muted-foreground mt-1.5 flex items-center gap-2 text-[12px] tabular-nums">
                    <span>{t.backend === "semgrep" ? "Semgrep" : "内置"}</span>
                    {t.finding_count > 0 && <span className="text-tone-blue">{t.finding_count} 待复核</span>}
                    <span className="ml-auto">{fmtDay(t.updated_at)}</span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </ScrollArea>
    </div>
  );
}

/** 审计任务：左侧常驻任务列表 + 右侧进度看板/详情（设计稿 S2）。 */
export function AuditTasksWorkspace() {
  // 发现页按 ?task=<id> 深链回来，直接落到那个任务的详情。
  const router = useRouter();
  const searchParams = useSearchParams();
  const [tasks, setTasks] = React.useState<AuditTask[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [search, setSearch] = React.useState("");
  const [selectedId, setSelectedId] = React.useState<number | null>(null);
  const [formOpen, setFormOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<AuditTask | null>(null);
  const [deleteTarget, setDeleteTarget] = React.useState<AuditTask | null>(null);

  const load = React.useCallback(async () => {
    try {
      const list = await api.auditTasks();
      setTasks(list);
    } catch (e) {
      toast.error(`审计任务加载失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  // 深链只在首次加载时消费一次：之后用户点返回不该被 URL 拉回原任务。
  const deepLinkConsumed = React.useRef(false);
  React.useEffect(() => {
    if (deepLinkConsumed.current) return;
    const raw = searchParams.get("task");
    if (!raw) return;
    const id = Number(raw);
    if (!Number.isFinite(id) || id <= 0) return;
    deepLinkConsumed.current = true;
    setSelectedId(id);
  }, [searchParams]);

  const selected = tasks.find((t) => t.id === selectedId) ?? null;
  const q = search.trim().toLowerCase();
  const rows = q
    ? tasks.filter((t) => [t.name, t.description, t.source_path].join(" ").toLowerCase().includes(q))
    : tasks;

  async function remove(task: AuditTask) {
    try {
      await api.deleteAuditTask(task.id);
      toast.success("任务已删除");
      if (selectedId === task.id) setSelectedId(null);
      void load();
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    }
  }

  return (
    <PageShell mode="fullHeight" className="gap-4 px-4 py-4 md:px-6 md:py-6">
      <PageHeader
        icon={<ClipboardList />}
        title="任务与进度"
        scope="审计作用域"
        description="实时进度、命中分布、候选清单，一屏掌握本轮审计"
        actions={
          <Button size="sm" onClick={() => router.push("/codeaudit")}>
            <Sparkles className="size-3.5" /> 发起审计
          </Button>
        }
      />

      <div className="flex min-h-0 flex-1 flex-col gap-4 lg:flex-row">
        <TaskListPanel
          rows={rows}
          loading={loading}
          query={q}
          selectedId={selectedId}
          onSelect={setSelectedId}
          onCreate={() => {
            setEditing(null);
            setFormOpen(true);
          }}
          search={search}
          onSearch={setSearch}
        />
        <div className="flex min-h-0 min-w-0 flex-1 flex-col">
          {selected ? (
            <TaskDetail
              task={selected}
              onBack={() => setSelectedId(null)}
              onEdit={() => {
                setEditing(selected);
                setFormOpen(true);
              }}
              onRefresh={() => void load()}
              onDelete={() => setDeleteTarget(selected)}
            />
          ) : (
            <div className="bg-card flex min-h-72 flex-1 flex-col items-center justify-center gap-2 rounded-lg border text-center">
              <FolderOpen className="text-muted-foreground size-8" />
              <p className="text-sm font-medium">{tasks.length > 0 ? "选择一个任务查看进度" : "还没有审计任务"}</p>
              <p className="text-muted-foreground max-w-xs text-xs">
                {tasks.length > 0
                  ? "从左侧列表选一个，右侧会显示实时扫描进度、命中分布和候选清单。"
                  : "用「发起审计」说一句话建任务，或手动新建。"}
              </p>
              <Button size="sm" className="mt-2" onClick={() => router.push("/codeaudit")}>
                <Sparkles className="size-3.5" /> 发起审计
              </Button>
            </div>
          )}
        </div>
      </div>

      <TaskFormDialog
        open={formOpen}
        onOpenChange={setFormOpen}
        initial={editing}
        onSaved={(saved) => {
          void load();
          setSelectedId(saved.id);
        }}
      />

      <AlertDialog open={deleteTarget !== null} onOpenChange={(v) => !v && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除审计任务「{deleteTarget?.name}」？</AlertDialogTitle>
            <AlertDialogDescription>
              任务的候选清单、扫描记录与复核会话都会一并移除，此操作不可撤销。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (deleteTarget) void remove(deleteTarget);
                setDeleteTarget(null);
              }}
            >
              删除
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </PageShell>
  );
}

export default AuditTasksWorkspace;
