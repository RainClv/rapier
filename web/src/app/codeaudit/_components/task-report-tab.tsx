"use client";

import * as React from "react";

import { DownloadIcon, FileTextIcon, Loader2Icon, PencilIcon, PlusIcon, SparklesIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Markdown } from "@/components/markdown";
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
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { fmtStamp } from "@/lib/time";
import type { AuditReport } from "@/lib/types";
import { cn } from "@/lib/utils";

const fmtTime = (ts: string) => fmtStamp(ts);

/** 任务详情里的「报告」Tab：本任务的报告列表 + 生成 + 增删改 + 预览导出。 */
export function TaskReportTab({
  taskId,
  taskName,
  onChanged,
}: {
  taskId: number;
  taskName: string;
  onChanged?: () => void;
}) {
  const [reports, setReports] = React.useState<AuditReport[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [preview, setPreview] = React.useState<AuditReport | null>(null);
  const [edit, setEdit] = React.useState<{ mode: "create" | "edit"; report?: AuditReport } | null>(null);
  const [title, setTitle] = React.useState("");
  const [content, setContent] = React.useState("");
  const [status, setStatus] = React.useState<"draft" | "final">("draft");
  const [saving, setSaving] = React.useState(false);
  const [genTitle, setGenTitle] = React.useState("");
  const [generating, setGenerating] = React.useState(false);
  const [deleteTarget, setDeleteTarget] = React.useState<AuditReport | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setReports(await api.auditReports(taskId));
    } catch (e) {
      toast.error(`报告加载失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  function openCreate() {
    setEdit({ mode: "create" });
    setTitle("");
    setContent("");
    setStatus("draft");
  }

  function openEdit(r: AuditReport) {
    setEdit({ mode: "edit", report: r });
    setTitle(r.title);
    setContent(r.content);
    setStatus(r.status);
  }

  async function save() {
    if (!edit || !title.trim() || saving) return;
    setSaving(true);
    try {
      const payload = { title: title.trim(), content, status, source: "manual" as const };
      if (edit.mode === "create") {
        await api.createAuditReport(taskId, payload);
        toast.success("报告已创建");
      } else if (edit.report) {
        await api.updateAuditReport(edit.report.id, payload);
        toast.success("报告已保存");
      }
      setEdit(null);
      await load();
      onChanged?.();
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function generate(alsoExport = false) {
    if (generating) return;
    setGenerating(true);
    try {
      const rep = await api.generateAuditReport(taskId, { title: genTitle.trim() });
      setGenTitle("");
      await load();
      toast.success("已从候选生成报告");
      setPreview(rep);
      if (alsoExport) {
        await api.downloadAuditReport(rep.id, rep.title);
        toast.success("报告已导出");
      }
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

  function doExport(r: AuditReport) {
    void api.downloadAuditReport(r.id, r.title).catch((e) => toast.error(`导出失败：${(e as Error).message}`));
  }

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="outline" onClick={() => void generate()} disabled={generating}>
          {generating ? <Loader2Icon className="size-3.5 animate-spin" /> : <SparklesIcon />} ＋ 从候选生成报告
        </Button>
        <Button size="sm" onClick={() => void generate(true)} disabled={generating}>
          <DownloadIcon className="size-3.5" /> 生成并导出
        </Button>
        <Input
          value={genTitle}
          onChange={(e) => setGenTitle(e.target.value)}
          placeholder="生成标题（留空用默认）"
          className="h-8 w-56 text-xs"
        />
        <Button size="sm" onClick={openCreate} className="ml-auto">
          <PlusIcon /> 新建报告
        </Button>
      </div>

      <div className="bg-card min-h-0 flex-1 overflow-hidden rounded-md border">
        <ScrollArea className="h-full [&_[data-slot=scroll-area-viewport]>div]:block!">
          {loading ? (
            <div className="text-muted-foreground py-12 text-center text-sm">加载中…</div>
          ) : reports.length === 0 ? (
            <div className="flex flex-col items-center gap-2 py-12 text-center">
              <FileTextIcon className="text-muted-foreground size-7" />
              <p className="text-muted-foreground text-sm">该任务还没有报告</p>
              <p className="text-muted-foreground max-w-xs text-xs">扫描完成后可从候选一键生成，或人工新建。</p>
            </div>
          ) : (
            <div className="divide-border divide-y">
              {reports.map((r) => (
                <div
                  key={r.id}
                  className="hover:bg-accent/40 flex min-w-0 items-center gap-3 px-3 py-2.5 transition-colors"
                >
                  <button type="button" className="min-w-0 flex-1 text-left" onClick={() => setPreview(r)}>
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <span className="truncate text-sm font-medium">{r.title || "未命名报告"}</span>
                      <Badge variant="outline" className="shrink-0 px-1 py-0 text-[12px]">
                        {r.source === "generated" ? "生成" : "人工"}
                      </Badge>
                      <Badge
                        variant="outline"
                        className={cn(
                          "shrink-0 px-1 py-0 text-[12px]",
                          r.status === "final"
                            ? "border-tone-green/40 text-tone-green"
                            : "border-border text-muted-foreground",
                        )}
                      >
                        {r.status === "final" ? "定稿" : "草稿"}
                      </Badge>
                    </div>
                    <p className="text-muted-foreground mt-0.5 line-clamp-1 text-xs">
                      {(r.content || "").slice(0, 140)}
                    </p>
                  </button>
                  <span className="text-muted-foreground shrink-0 text-[12px] tabular-nums">
                    {fmtTime(r.updated_at)}
                  </span>
                  <div className="flex shrink-0 items-center gap-0.5">
                    <Button size="icon-sm" variant="ghost" title="导出" onClick={() => doExport(r)}>
                      <DownloadIcon />
                    </Button>
                    <Button size="icon-sm" variant="ghost" title="编辑" onClick={() => openEdit(r)}>
                      <PencilIcon />
                    </Button>
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      className="text-destructive hover:text-destructive"
                      title="删除"
                      onClick={() => setDeleteTarget(r)}
                    >
                      <Trash2Icon />
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </ScrollArea>
      </div>

      {/* 预览 */}
      <Sheet open={preview !== null} onOpenChange={(v) => !v && setPreview(null)}>
        <SheetContent className="flex w-full flex-col gap-0 p-0 sm:max-w-2xl">
          <SheetHeader className="border-b px-4 py-3">
            <SheetTitle className="truncate text-left">{preview?.title || "审计报告"}</SheetTitle>
            {preview && (
              <div className="text-muted-foreground flex items-center gap-2 pt-1 text-[12px]">
                <Badge variant="outline" className="px-1 py-0 text-[12px]">
                  {preview.source === "generated" ? "生成" : "人工"}
                </Badge>
                <Badge
                  variant="outline"
                  className={cn(
                    "px-1 py-0 text-[12px]",
                    preview.status === "final"
                      ? "border-tone-green/40 text-tone-green"
                      : "border-border text-muted-foreground",
                  )}
                >
                  {preview.status === "final" ? "定稿" : "草稿"}
                </Badge>
                <span className="tabular-nums">{preview.candidate_ids.length} 条候选</span>
                <span className="ml-auto tabular-nums">更新于 {fmtTime(preview.updated_at)}</span>
              </div>
            )}
          </SheetHeader>
          <ScrollArea className="min-h-0 flex-1 [&_[data-slot=scroll-area-viewport]>div]:block!">
            <div className="px-5 py-4">
              {preview?.content ? (
                <Markdown text={preview.content} />
              ) : (
                <p className="text-muted-foreground py-16 text-center text-sm">（报告正文为空）</p>
              )}
            </div>
          </ScrollArea>
          {preview && (
            <div className="flex flex-wrap items-center gap-2 border-t px-4 py-3">
              <Button size="sm" variant="outline" onClick={() => doExport(preview)}>
                <DownloadIcon /> 导出 Markdown
              </Button>
              <Button size="sm" variant="outline" disabled title="待决策：需新增导出后端与排版依赖">
                导出 PDF <span className="text-muted-foreground ml-1 text-[12px]">待决策</span>
              </Button>
              <Button size="sm" variant="outline" disabled title="待决策：需新增导出后端与排版依赖">
                导出 DOCX <span className="text-muted-foreground ml-1 text-[12px]">待决策</span>
              </Button>
              <span className="flex-1" />
              <Button size="sm" onClick={() => openEdit(preview)}>
                <PencilIcon /> 编辑正文
              </Button>
            </div>
          )}
        </SheetContent>
      </Sheet>

      {/* 新建/编辑 */}
      <Dialog open={edit !== null} onOpenChange={(v) => !v && setEdit(null)}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>{edit?.mode === "create" ? "新建报告" : "编辑报告"}</DialogTitle>
            <DialogDescription>正文支持 Markdown。编辑生成报告会标记为人工来源。</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="tr-title" className="text-xs">
                标题
              </Label>
              <Input
                id="tr-title"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder={`${taskName} · 审计报告`}
                className="text-sm"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="tr-content" className="text-xs">
                正文（Markdown）
              </Label>
              <Textarea
                id="tr-content"
                value={content}
                onChange={(e) => setContent(e.target.value)}
                rows={12}
                className="font-mono text-xs"
              />
            </div>
            <div className="flex items-center justify-between gap-3">
              <span className="text-muted-foreground text-[12px]">状态</span>
              <Select value={status} onValueChange={(v) => setStatus(v as "draft" | "final")}>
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
            <Button onClick={() => void save()} disabled={saving || !title.trim()}>
              {saving && <Loader2Icon className="size-3.5 animate-spin" />}
              {edit?.mode === "create" ? "创建" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={deleteTarget !== null} onOpenChange={(v) => !v && setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除报告「{deleteTarget?.title}」？</AlertDialogTitle>
            <AlertDialogDescription>此操作不可撤销。</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void remove()}>删除</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
