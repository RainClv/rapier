"use client";

import type * as React from "react";

import { AlertTriangle, FileTextIcon } from "lucide-react";

import { Markdown } from "@/components/markdown";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { Finding } from "@/lib/types";

/**
 * 报告查看器：漏洞报告的统一展示组件。任务「报告」Tab 与漏洞详情页共用它，
 * 保证两处看到的是同一种报告、同一套来源/新鲜度标识。
 *
 * 只负责展示正文与状态；操作按钮（复制/导出/重生成/跳转）由调用方通过 actions
 * 注入——任务 Tab 只给「复制/跳转详情」，漏洞详情给全套，避免误操作。
 */
export function ReportViewer({
  finding,
  title = "详细报告",
  actions,
  compact = false,
  emptyHint,
}: {
  finding: Finding;
  title?: string;
  actions?: React.ReactNode;
  /** 紧凑模式：空态只给一句话，不引导生成（任务 Tab 用，避免误操作）。 */
  compact?: boolean;
  emptyHint?: React.ReactNode;
}) {
  const badge =
    finding.report_source === "template" ? (
      <Badge
        variant="outline"
        className="border-sky-500/60 text-tone-cyan"
        title="正文由结构化字段与已捕获证据自动编排，未经模型撰写"
      >
        模板生成
      </Badge>
    ) : null;

  return (
    <Card>
      <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <CardTitle className="text-sm">{title}</CardTitle>
          {badge}
        </div>
        {actions ? <div className="flex items-center gap-1">{actions}</div> : null}
      </CardHeader>
      <CardContent>
        {finding.report_stale ? (
          <Alert className="mb-2">
            <AlertDescription>流量证据已变更，详细报告待更新。</AlertDescription>
          </Alert>
        ) : null}
        {finding.report ? (
          <Markdown text={finding.report} />
        ) : (
          <Alert>
            <AlertDescription className={compact ? undefined : "flex flex-col gap-3"}>
              <span className="inline-flex items-center gap-1.5">
                <FileTextIcon className="size-3.5 shrink-0" />
                {emptyHint ?? (
                  <>
                    <AlertTriangle className="inline size-3.5" />
                    该漏洞还没有详细报告。reporter
                    在漏洞登记后自动撰写；若长期为空，通常是会话中断、模型配额耗尽，或该漏洞从未触发报告流程。
                  </>
                )}
              </span>
            </AlertDescription>
          </Alert>
        )}
      </CardContent>
    </Card>
  );
}
