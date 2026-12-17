"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import {
  CheckIcon,
  DownloadIcon,
  FileTextIcon,
  Loader2Icon,
  MoreHorizontalIcon,
  PencilIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  SparklesIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
import { PageHeader } from "@/components/shell/page-header";
import { PageShell } from "@/components/shell/page-shell";
import { TablePagination } from "@/components/table-pagination";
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
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { fmtStamp } from "@/lib/time";
import type { AuditReportWithTask, AuditTask } from "@/lib/types";
import { cn } from "@/lib/utils";

type EditState = { mode: "create" | "edit"; report?: AuditReportWithTask; taskId: number };

const fmtTime = (ts: string) => fmtStamp(ts);

/**
 * 审计报告管理页：跨任务汇总，支持新建、编辑、删除、从候选生成、预览与导出。
 * 版式对齐渗透侧漏洞概览：页头 → 统计带 → sticky 筛选 → Card 表格 + 分页。
 */
export default function AuditReportsPage() {
  const router = useRouter();
  const [reports, setReports] = React.useState<AuditReportWithTask[]>([]);
  const [tasks, setTasks] = React.useState<AuditTask[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [search, setSearch] = React.useState("");
  const [status, setStatus] = React.useState("all");
  const [source, setSource] = React.useState("all");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);

  // 预览
  const [preview, setPreview] = React.useState<AuditReportWithTask | null>(null);
  const [previewContent, setPreviewContent] = React.useState("");
  const [previewLoading, setPreviewLoading] = React.useState(false);
  // 编辑 / 新建
  const [edit, setEdit] = React.useState<EditState | null>(null);
  const [editTitle, setEditTitle] = React.useState("");
  const [editContent, setEditContent] = React.useState("");
  const [editStatus, setEditStatus] = React.useState<"draft" | "final">("draft");
  const [editTask, setEditTask] = React.useState<number>(0);
  const [saving, setSaving] = React.useState(false);
  // 生成范围（左栏顶部，直接映射 generateAuditReport 的 statuses）
  const [scopeTask, setScopeTask] = React.useState<number>(0);
  const [scopePreset, setScopePreset] = React.useState<"confirmed" | "confirmed+open">("confirmed+open");
  const [genTitle, setGenTitle] = React.useState("");
  const [generating, setGenerating] = React.useState(false);
  // 删除
  const [deleteTarget, setDeleteTarget] = React.useState<AuditReportWithTask | null>(null);

  const loadTasks = React.useCallback(async () => {
    try {
      const list = await api.auditTasks();
      setTasks(list);
      if (list.length > 0) setEditTask((cur) => cur || list[0].id);
      if (list.length > 0) setScopeTask((cur) => cur || list[0].id);
    } catch {
      /* 任务只用于新建/生成的下拉，失败不阻断报告列表 */
    }
  }, []);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.allAuditReports();
      setReports(list);
    } catch (e) {
      toast.error(`报告列表加载失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    void loadTasks();
  }, [load, loadTasks]);

  const filtered = React.useMemo(() => {
    const q = search.trim().toLowerCase();
    return reports.filter((r) => {
      if (status !== "all" && r.status !== status) return false;
      if (source !== "all" && r.source !== source) return false;
      if (q && ![r.title, r.task_name, r.content].join(" ").toLowerCase().includes(q)) return false;
      return true;
    });
  }, [reports, search, status, source]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: 依赖筛选变量是为了变更时重置页码，属于有意触发
  React.useEffect(() => {
    setPage(1);
  }, [search, status, source]);

  const pageRows = React.useMemo(
    () => filtered.slice((page - 1) * pageSize, page * pageSize),
    [filtered, page, pageSize],
  );

  const counts = React.useMemo(() => {
    let draft = 0,
      final = 0,
      generated = 0,
      manual = 0;
    for (const r of reports) {
      if (r.status === "draft") draft++;
      if (r.status === "final") final++;
      if (r.source === "generated") generated++;
      if (r.source === "manual") manual++;
    }
    return { draft, final, generated, manual };
  }, [reports]);

  async function openPreview(r: AuditReportWithTask) {
    setPreview(r);
    setPreviewContent("");
    setPreviewLoading(true);
    try {
      const full = await api.auditReport(r.id);
      setPreviewContent(full.content);
    } catch (e) {
      toast.error(`报告加载失败：${(e as Error).message}`);
    } finally {
      setPreviewLoading(false);
    }
  }

  function openCreate() {
    setEdit({ mode: "create", taskId: tasks[0]?.id ?? 0 });
    setEditTitle("");
    setEditContent("");
    setEditStatus("draft");
    setEditTask(tasks[0]?.id ?? 0);
  }

  function openEdit(r: AuditReportWithTask) {
    setEdit({ mode: "edit", report: r, taskId: r.audit_task_id });
    setEditTitle(r.title);
    setEditContent(r.content);
    setEditStatus(r.status);
    setEditTask(r.audit_task_id);
  }

  async function saveEdit() {
    if (!edit || !editTitle.trim() || saving) return;
    setSaving(true);
    try {
      const payload = {
        title: editTitle.trim(),
        content: editContent,
        status: editStatus,
        source: edit.mode === "create" ? ("manual" as const) : edit.report?.source,
      };
      if (edit.mode === "create") {
        if (!editTask) {
          toast.error("请先创建审计任务");
          return;
        }
        await api.createAuditReport(editTask, payload);
        toast.success("报告已创建");
      } else if (edit.report) {
        await api.updateAuditReport(edit.report.id, payload);
        toast.success("报告已保存");
      }
      setEdit(null);
      await load();
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function generate() {
    if (!scopeTask || generating) return;
    const statuses = scopePreset === "confirmed" ? ["confirmed"] : ["confirmed", "open"];
    setGenerating(true);
    try {
      const rep = await api.generateAuditReport(scopeTask, {
        title: genTitle.trim(),
        statuses,
      });
      setGenTitle("");
      await load();
      toast.success("已从候选生成报告");
      await openPreview({ ...rep, task_name: tasks.find((t) => t.id === scopeTask)?.name ?? "" });
    } catch (e) {
      toast.error(`生成失败：${(e as Error).message}`);
    } finally {
      setGenerating(false);
    }
  }

  async function remove() {
    if (!deleteTarget) return;
    try {
      await api.deleteAuditReport(deleteTarget.id);
      if (preview?.id === deleteTarget.id) setPreview(null);
      setDeleteTarget(null);
      await load();
      toast.success("报告已删除");
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    }
  }

  function doExport(r: AuditReportWithTask) {
    void api.downloadAuditReport(r.id, r.title).catch((e) => toast.error(`导出失败：${(e as Error).message}`));
  }

  async function markFinal(r: AuditReportWithTask) {
    try {
      await api.updateAuditReport(r.id, {
        title: r.title,
        content: previewContent || r.content,
        status: "final",
      });
      toast.success("已标记为定稿");
      setPreview({ ...r, status: "final" });
      await load();
    } catch (e) {
      toast.error(`标记定稿失败：${(e as Error).message}`);
    }
  }

  return (
    <PageShell mode="fullHeight" className="gap-4 px-4 py-4 md:px-6 md:py-6">
      <PageHeader
        icon={<FileTextIcon />}
        title="审计报告"
        scope="审计作用域"
        description="从已复核候选一键编排，预览确认后导出交付"
        actions={
          <>
            <Button size="sm" variant="outline" onClick={openCreate}>
              <PlusIcon /> 新建报告
            </Button>
            <Button size="sm" onClick={() => void generate()} disabled={generating || !scopeTask}>
              {generating ? <Loader2Icon className="size-3.5 animate-spin" /> : <SparklesIcon />} ＋ 从候选生成报告
            </Button>
          </>
        }
      />

      <div className="grid min-h-0 flex-1 grid-cols-1 gap-4 lg:grid-cols-[360px_1fr] md:gap-6">
        {/* 左栏：生成范围 + 报告列表 */}
        <div className="flex min-h-0 min-w-0 flex-col gap-3">
          <Card className="gap-0 py-0">
            <CardContent className="px-3 py-3">
              <p className="text-muted-foreground text-[12px] font-medium">生成范围</p>
              <div className="mt-2 flex flex-col gap-2">
                <Select value={String(scopeTask)} onValueChange={(v) => setScopeTask(Number(v))}>
                  <SelectTrigger size="sm" className="w-full text-xs">
                    <SelectValue placeholder="选择审计任务" />
                  </SelectTrigger>
                  <SelectContent>
                    {tasks.map((t) => (
                      <SelectItem key={t.id} value={String(t.id)}>
                        {t.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ["confirmed", "仅已确认"],
                      ["confirmed+open", "含待复核"],
                    ] as const
                  ).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      onClick={() => setScopePreset(val)}
                      aria-pressed={scopePreset === val}
                      className={cn(
                        "inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[12px] transition-colors",
                        scopePreset === val
                          ? "border-primary/40 bg-primary/10 text-foreground"
                          : "border-border text-muted-foreground hover:bg-muted",
                      )}
                    >
                      {scopePreset === val && <CheckIcon className="size-3" aria-hidden="true" />}
                      {label}
                    </button>
                  ))}
                </div>
                <Input
                  value={genTitle}
                  onChange={(e) => setGenTitle(e.target.value)}
                  placeholder="报告标题（留空用默认）"
                  className="h-8 w-full text-xs"
                  aria-label="生成报告标题"
                />
              </div>
            </CardContent>
          </Card>

          {/* 摘要带：来源与状态数字，点击即筛选 */}
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-border/60 bg-card/60 px-3 py-2 text-xs">
            <span className="flex items-center gap-1.5 font-medium" title="报告总数（不受当前筛选影响）">
              <FileTextIcon className="size-3.5 text-primary" aria-hidden="true" />共{" "}
              <span className="tabular-nums text-primary">{reports.length}</span>
            </span>
            <span className="h-3 w-px bg-border" aria-hidden="true" />
            {(["draft", "final"] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatus(status === st ? "all" : st)}
                aria-pressed={status === st}
                className={cn(
                  "text-muted-foreground flex items-center gap-1 rounded px-1.5 py-0.5 transition-colors hover:bg-muted hover:text-foreground",
                  status === st && "bg-muted text-foreground",
                )}
              >
                <span>{st === "draft" ? "草稿" : "定稿"}</span>
                <span className="font-semibold tabular-nums">{st === "draft" ? counts.draft : counts.final}</span>
              </button>
            ))}
            <span className="h-3 w-px bg-border" aria-hidden="true" />
            {(["generated", "manual"] as const).map((src) => (
              <button
                key={src}
                type="button"
                onClick={() => setSource(source === src ? "all" : src)}
                aria-pressed={source === src}
                className={cn(
                  "text-muted-foreground flex items-center gap-1 rounded px-1.5 py-0.5 transition-colors hover:bg-muted hover:text-foreground",
                  source === src && "bg-muted text-foreground",
                )}
              >
                <span>{src === "generated" ? "生成" : "人工"}</span>
                <span className="font-semibold tabular-nums">
                  {src === "generated" ? counts.generated : counts.manual}
                </span>
              </button>
            ))}
          </div>

          {/* 搜索与筛选 */}
          <div className="flex flex-wrap items-center gap-2 rounded-xl border border-border/60 bg-card/95 px-2.5 py-2 shadow-sm">
            <InputGroup className="min-w-0 flex-1">
              <InputGroupInput
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索报告标题、任务、正文…"
                aria-label="搜索审计报告"
              />
              <InputGroupAddon>
                <SearchIcon aria-hidden="true" />
              </InputGroupAddon>
            </InputGroup>
            <Button size="icon-sm" variant="ghost" onClick={() => void load()} title="刷新">
              <RefreshCwIcon className="size-3.5" />
            </Button>
            <span className="text-muted-foreground ml-auto text-xs tabular-nums">{filtered.length} 份</span>
          </div>

          <Card className="gap-0 py-0">
            <CardContent className="px-0">
              {loading ? (
                <div className="text-muted-foreground py-16 text-center text-sm">加载中…</div>
              ) : filtered.length === 0 ? (
                <div className="flex flex-col items-center gap-2 py-16 text-center">
                  <FileTextIcon className="text-muted-foreground size-8" />
                  <p className="text-sm">
                    {search || status !== "all" || source !== "all" ? "没有匹配的报告" : "还没有审计报告"}
                  </p>
                  <p className="text-muted-foreground max-w-xs text-xs">
                    从审计任务的候选一键生成，或新建一份人工报告。
                  </p>
                  {!search && status === "all" && source === "all" && (
                    <Button size="sm" onClick={openCreate}>
                      <PlusIcon /> 新建报告
                    </Button>
                  )}
                </div>
              ) : (
                <>
                  <div className="divide-border divide-y">
                    {pageRows.map((r) => {
                      const active = preview?.id === r.id;
                      return (
                        <div
                          key={r.id}
                          className={cn(
                            "group relative px-3 py-2.5 transition-colors",
                            active ? "bg-primary/10" : "hover:bg-accent/40",
                          )}
                        >
                          <button
                            type="button"
                            className="block w-full min-w-0 pr-6 text-left"
                            onClick={() => void openPreview(r)}
                          >
                            <span className="block truncate text-sm font-medium">{r.title || "未命名报告"}</span>
                            <span className="text-muted-foreground mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px]">
                              <span>{r.source === "generated" ? "生成" : "人工"}</span>
                              <span>·</span>
                              <span className={r.status === "final" ? "text-tone-green" : undefined}>
                                {r.status === "final" ? "定稿" : "草稿"}
                              </span>
                              {r.source === "generated" && (
                                <>
                                  <span>·</span>
                                  <span className="tabular-nums">{r.candidate_ids.length} 条候选</span>
                                </>
                              )}
                              <span>·</span>
                              <span className="tabular-nums">{fmtTime(r.updated_at)}</span>
                            </span>
                          </button>
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                className="text-muted-foreground absolute top-2 right-2"
                                title="更多操作"
                              >
                                <MoreHorizontalIcon />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem onSelect={() => void openPreview(r)}>
                                <FileTextIcon /> 预览
                              </DropdownMenuItem>
                              <DropdownMenuItem onSelect={() => doExport(r)}>
                                <DownloadIcon /> 导出 Markdown
                              </DropdownMenuItem>
                              <DropdownMenuItem onSelect={() => openEdit(r)}>
                                <PencilIcon /> 编辑
                              </DropdownMenuItem>
                              <DropdownMenuItem onSelect={() => router.push(`/codeaudit?task=${r.audit_task_id}`)}>
                                查看来源任务
                              </DropdownMenuItem>
                              <DropdownMenuItem variant="destructive" onSelect={() => setDeleteTarget(r)}>
                                <Trash2Icon /> 删除
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </div>
                      );
                    })}
                  </div>
                  <TablePagination
                    page={page}
                    pageSize={pageSize}
                    total={filtered.length}
                    onPageChange={setPage}
                    onPageSizeChange={(n) => {
                      setPageSize(n);
                      setPage(1);
                    }}
                    pageSizeOptions={[10, 20, 50]}
                  />
                </>
              )}
            </CardContent>
          </Card>
        </div>

        {/* 右栏：报告预览（内联常驻，选中即更新） */}
        <Card className="gap-0 py-0 lg:sticky lg:top-4">
          {preview ? (
            <>
              <div className="border-b px-5 py-4">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="truncate text-lg font-semibold tracking-tight">{preview.title || "未命名报告"}</h2>
                  <Badge
                    variant="outline"
                    className={cn(
                      "shrink-0 px-1.5 py-0 text-[12px]",
                      preview.status === "final"
                        ? "border-tone-green/40 text-tone-green"
                        : "border-border text-muted-foreground",
                    )}
                  >
                    {preview.status === "final" ? "定稿" : "草稿"}
                  </Badge>
                  <Badge variant="outline" className="shrink-0 px-1.5 py-0 text-[12px]">
                    {preview.source === "generated" ? "生成" : "人工"}
                  </Badge>
                </div>
                <p className="text-muted-foreground mt-1 text-[12px]">
                  任务：{preview.task_name || `任务 #${preview.audit_task_id}`} · 更新于 {fmtTime(preview.updated_at)} ·{" "}
                  {preview.candidate_ids.length} 条候选
                </p>

                {/* 导出区：Markdown 立即可用，PDF/DOCX 为待决策占位 */}
                <div className="mt-3 flex flex-wrap items-center gap-2">
                  <Button size="sm" onClick={() => doExport(preview)}>
                    <DownloadIcon /> 导出 Markdown
                  </Button>
                  <Button size="sm" variant="outline" disabled title="待决策：需新增导出后端与排版依赖">
                    导出 PDF <span className="text-muted-foreground ml-1 text-[12px]">待决策</span>
                  </Button>
                  <Button size="sm" variant="outline" disabled title="待决策：需新增导出后端与排版依赖">
                    导出 DOCX <span className="text-muted-foreground ml-1 text-[12px]">待决策</span>
                  </Button>
                  <span className="flex-1" />
                  <Button size="sm" variant="outline" onClick={() => openEdit(preview)}>
                    <PencilIcon /> 编辑正文
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={preview.status === "final"}
                    onClick={() => void markFinal(preview)}
                  >
                    <CheckIcon /> {preview.status === "final" ? "已定稿" : "标记定稿"}
                  </Button>
                </div>
              </div>
              <ScrollArea className="min-h-[440px] max-h-[70vh]">
                <div className="px-5 py-4">
                  {previewLoading ? (
                    <div className="text-muted-foreground flex items-center justify-center gap-2 py-16 text-sm">
                      <Loader2Icon className="size-4 animate-spin" /> 加载中…
                    </div>
                  ) : previewContent ? (
                    <Markdown text={previewContent} />
                  ) : (
                    <p className="text-muted-foreground py-16 text-center text-sm">（报告正文为空）</p>
                  )}
                </div>
              </ScrollArea>
            </>
          ) : (
            <div className="text-muted-foreground flex min-h-[440px] flex-col items-center justify-center gap-2 py-16 text-center">
              <FileTextIcon className="size-9 opacity-60" />
              <p className="text-sm">从左侧选择一份报告查看预览</p>
              <p className="max-w-xs text-xs">选中后可在上方导出 Markdown、编辑正文或标记定稿。</p>
            </div>
          )}
        </Card>
      </div>

      {/* 新建 / 编辑弹窗 */}
      <Dialog open={edit !== null} onOpenChange={(v) => !v && setEdit(null)}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>{edit?.mode === "create" ? "新建审计报告" : "编辑审计报告"}</DialogTitle>
            <DialogDescription>
              正文支持 Markdown。人工报告可自由撰写；编辑生成报告会自动标记为人工来源。
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3">
            {edit?.mode === "create" && (
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ar-task" className="text-xs">
                  所属任务
                </Label>
                <Select value={String(editTask)} onValueChange={(v) => setEditTask(Number(v))}>
                  <SelectTrigger id="ar-task" className="text-sm">
                    <SelectValue placeholder="选择审计任务" />
                  </SelectTrigger>
                  <SelectContent>
                    {tasks.map((t) => (
                      <SelectItem key={t.id} value={String(t.id)}>
                        {t.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            )}
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ar-title" className="text-xs">
                报告标题
              </Label>
              <Input
                id="ar-title"
                value={editTitle}
                onChange={(e) => setEditTitle(e.target.value)}
                placeholder="例如：订单服务 安全审计报告"
                className="text-sm"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="ar-content" className="text-xs">
                报告正文（Markdown）
              </Label>
              <Textarea
                id="ar-content"
                value={editContent}
                onChange={(e) => setEditContent(e.target.value)}
                rows={12}
                placeholder="# 审计结论&#10;&#10;在这里撰写报告正文…"
                className="font-mono text-xs"
              />
            </div>
            <div className="flex items-center justify-between gap-3">
              <span className="text-muted-foreground text-[12px]">状态</span>
              <Select value={editStatus} onValueChange={(v) => setEditStatus(v as "draft" | "final")}>
                <SelectTrigger className="w-32 text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="draft">草稿</SelectItem>
                  <SelectItem value="final">定稿</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setEdit(null)} disabled={saving}>
              取消
            </Button>
            <Button onClick={() => void saveEdit()} disabled={saving || !editTitle.trim()}>
              {saving && <Loader2Icon className="size-3.5 animate-spin" />}
              {edit?.mode === "create" ? "创建" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 删除确认 */}
      <AlertDialog open={deleteTarget !== null} onOpenChange={(v) => !v && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除报告「{deleteTarget?.title}」？</AlertDialogTitle>
            <AlertDialogDescription>报告正文会一并移除，此操作不可撤销。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void remove()}>删除</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </PageShell>
  );
}
