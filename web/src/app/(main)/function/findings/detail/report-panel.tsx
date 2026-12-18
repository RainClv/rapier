"use client";

// 报告面板：从原 /function/findings/report 独立页整块搬来，挂进详情的「报告」标签。
// 生成/复现/下载仍全部由用户主动触发；进入标签本身不产生任何写操作。
import * as React from "react";

import Link from "next/link";

import { DownloadIcon, FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { DocxPreview } from "@/components/docx-preview";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { StatusBadge } from "@/components/status-badge";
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
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { Finding } from "@/lib/types";

export function FindingReportPanel({
  findingId,
  contextTaskId,
  from,
  finding,
  onChanged,
}: {
  findingId: string;
  contextTaskId: string;
  from: string;
  finding: Finding;
  onChanged: () => void;
}) {
  const [confirmOpen, setConfirmOpen] = React.useState(false);
  const [mode, setMode] = React.useState<"template" | "ai">("template");
  const [generating, setGenerating] = React.useState(false);
  const [downloading, setDownloading] = React.useState<"docx" | "md-single" | null>(null);

  // 生成是主动动作：只有用户在确认框里选定方式并确认后才执行。
  // template = 结构化字段确定性编排（零额度）；ai = reporter 独立会话按证据撰写。
  const generate = React.useCallback(async () => {
    if (!finding || finding.inherited || generating) return;
    setGenerating(true);
    try {
      if (mode === "template") {
        const result = await api.fillFindingTemplateReports({
          ids: [finding.finding_id || finding.id],
          overwrite: true,
        });
        if (result.filled > 0) {
          toast.success(finding.report ? "已用模板重新生成报告" : "已用模板生成报告");
        } else if (result.failed > 0) {
          toast.error(`模板生成失败：${result.errors?.[0] ?? "原因未知"}`);
        } else {
          toast.info("未写入：请刷新后重试");
        }
      } else {
        const result = await api.regenerateFindingReport(findingId);
        toast.success(result.already_running ? "该报告已在生成中" : "已开始生成报告", {
          description: "报告由独立会话写入，完成后点刷新查看结果。",
        });
      }
      setConfirmOpen(false);
      // ai 模式是异步会话，稍后再刷新；template 是同步写入，立即刷新。
      if (mode === "template") onChanged();
    } catch (e) {
      toast.error(`生成失败：${(e as Error).message}`);
    } finally {
      setGenerating(false);
    }
  }, [finding, findingId, generating, mode, onChanged]);

  // 下载是主动动作：报告生成完毕后在交付区直接下载。
  const download = React.useCallback(
    async (format: "docx" | "md-single") => {
      if (!finding || downloading) return;
      setDownloading(format);
      try {
        await api.exportFindings({ format, scope: "selected", ids: [finding.finding_id || finding.id] });
        toast.success(format === "docx" ? "已下载 Word 报告" : "已下载 Markdown 报告");
      } catch (e) {
        toast.error(`下载失败：${(e as Error).message}`);
      } finally {
        setDownloading(null);
      }
    },
    [downloading, finding],
  );

  const detailHref = `/function/findings/detail?id=${encodeURIComponent(findingId)}${contextTaskId ? `&context_task=${encodeURIComponent(contextTaskId)}` : ""}${from ? `&from=${encodeURIComponent(from)}` : ""}`;
  const hasReport = !!finding.report?.trim();
  const reportState = finding.report_stale ? "stale" : hasReport ? "current" : "missing";
  const stateLabel = reportState === "stale" ? "待更新" : reportState === "current" ? "已生成" : "未生成";

  return (
    <div className="flex flex-col gap-4">
      <div className="text-muted-foreground flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px]">
        <Link href={detailHref} className="text-primary hover:underline">
          返回漏洞概览
        </Link>
        <span>报告、复现与下载在本标签内完成</span>
      </div>

      {/* 状态区：只读展示报告当前状态，不提供任何生成动作。 */}
      <Card className="gap-2 py-0">
        <CardHeader className="py-2">
          <CardTitle className="text-sm">报告状态</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-3 pb-3 text-xs">
          <Badge variant={reportState === "current" ? "default" : "outline"}>{stateLabel}</Badge>
          {finding.report_source === "template" ? (
            <Badge variant="outline" className="border-sky-500/60 text-tone-cyan">
              模板生成
            </Badge>
          ) : null}
          {reportState === "stale" ? <span className="text-tone-amber">证据已变更，建议重新生成后再下载。</span> : null}
          <StatusBadge domain="verification" value={finding.verification ?? "unverified"} dot />
        </CardContent>
      </Card>

      {/* 复现区：主动点「发起复测」才执行，进入标签不触发。 */}
      <FindingRetestPanel
        key={findingId}
        findingId={findingId}
        findingName={finding.name}
        readOnly={finding.inherited}
        onCompleted={onChanged}
      />

      {/* 生成区：本标签唯一的报告生成按钮，点击后选方式并确认才执行。 */}
      <Card className="gap-2 py-0">
        <CardHeader className="py-2">
          <CardTitle className="text-sm">报告生成</CardTitle>
          <CardDescription>用已落库字段确定性编排，或由独立会话按证据撰写。</CardDescription>
        </CardHeader>
        <CardContent>
          <Button variant="outline" size="sm" disabled={finding.inherited} onClick={() => setConfirmOpen(true)}>
            <FileTextIcon className="size-4" /> {hasReport ? "重新生成报告" : "生成报告"}
          </Button>
          {finding.inherited ? (
            <p className="text-muted-foreground mt-2 text-xs">继承的漏洞只读，请到来源任务生成或修改报告。</p>
          ) : null}
        </CardContent>
      </Card>

      {/* 交付区：报告生成后可直接预览与下载。 */}
      <Card className="gap-2 py-0">
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 py-2">
          <CardTitle className="text-sm">报告下载</CardTitle>
          {hasReport ? (
            <div className="flex items-center gap-1">
              <Button
                variant="ghost"
                size="sm"
                disabled={!!downloading}
                onClick={() => void download("docx")}
                title="下载 Word 报告"
              >
                <DownloadIcon className="size-4" />
                {downloading === "docx" ? "生成中…" : "Word (.docx)"}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={!!downloading}
                onClick={() => void download("md-single")}
                title="下载 Markdown 报告（截图内嵌）"
              >
                <DownloadIcon className="size-4" />
                {downloading === "md-single" ? "生成中…" : "Markdown (.md)"}
              </Button>
            </div>
          ) : null}
        </CardHeader>
        <CardContent className="p-3">
          {hasReport && finding.finding_id ? (
            <DocxPreview findingId={finding.finding_id} contextTask={contextTaskId || undefined} />
          ) : (
            <div className="text-muted-foreground py-10 text-center text-xs">
              报告尚未生成。点上方「生成报告」后即可在此预览与下载。
            </div>
          )}
        </CardContent>
      </Card>

      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{hasReport ? "重新生成报告" : "生成报告"}</AlertDialogTitle>
            <AlertDialogDescription>
              选择生成方式，确认后才执行。已有正文会被当前证据重出的结果覆盖。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <RadioGroup value={mode} onValueChange={(v) => setMode(v as typeof mode)} className="py-2">
            <div className="flex items-start gap-2 rounded-md border p-3">
              <RadioGroupItem value="template" id="report-mode-template" className="mt-0.5" />
              <Label htmlFor="report-mode-template" className="flex flex-col gap-0.5 font-normal">
                <span className="text-sm font-medium">模板快速生成（推荐）</span>
                <span className="text-muted-foreground text-xs">
                  用已落库字段与证据确定性编排，秒级完成、不消耗模型额度。
                </span>
              </Label>
            </div>
            <div className="flex items-start gap-2 rounded-md border p-3">
              <RadioGroupItem value="ai" id="report-mode-ai" className="mt-0.5" />
              <Label htmlFor="report-mode-ai" className="flex flex-col gap-0.5 font-normal">
                <span className="text-sm font-medium">AI 深度撰写</span>
                <span className="text-muted-foreground text-xs">
                  由独立会话读取证据撰写，质量更高、耗时更久，消耗模型额度。
                </span>
              </Label>
            </div>
          </RadioGroup>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={generating}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={generating}
              onClick={(event) => {
                event.preventDefault();
                void generate();
              }}
            >
              {generating ? (
                <>
                  <Spinner data-icon="inline-start" /> 生成中…
                </>
              ) : (
                "确认生成"
              )}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
