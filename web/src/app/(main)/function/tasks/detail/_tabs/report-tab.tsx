"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, CheckIcon, CopyIcon, FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Finding, Severity } from "@/lib/types";
import { copyText } from "@/lib/utils";

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low"];
const SEV_LABEL: Record<Severity, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
};

/** 复制报告 Markdown：任务报告 Tab 对每条报告只给复制与跳转。 */
function MiniCopy({ text }: { text: string }) {
  const [copied, setCopied] = React.useState(false);
  async function copy() {
    const ok = await copyText(text);
    if (!ok) {
      toast.error("复制失败，请手动选择文本复制");
      return;
    }
    setCopied(true);
    toast.success("已复制报告");
    setTimeout(() => setCopied(false), 1500);
  }
  return (
    <Button size="sm" variant="ghost" onClick={copy} title="复制该漏洞报告">
      {copied ? <CheckIcon /> : <CopyIcon />}
      复制
    </Button>
  );
}

export function ReportTab({ taskId }: { taskId: string }) {
  const [items, setItems] = React.useState<Finding[]>([]);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .findingReportBundle(taskId)
      .then((r) => {
        if (active) setItems(r.items ?? []);
      })
      .catch(() => {
        if (active) setItems([]);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  const counts = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const f of items) m[f.severity] = (m[f.severity] ?? 0) + 1;
    return m;
  }, [items]);
  const withReport = items.filter((f) => !!f.report).length;

  let content: React.ReactNode;
  if (loading) {
    content = (
      <div className="text-muted-foreground flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        加载中…
      </div>
    );
  } else if (items.length === 0) {
    content = (
      <div className="text-muted-foreground flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        本次任务暂无漏洞报告
      </div>
    );
  } else {
    content = (
      <div className="flex flex-col gap-4">
        {items.map((f) => (
          <Card key={f.finding_id ?? f.id} className="gap-0 overflow-hidden py-0">
            <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 border-b py-2">
              <CardTitle className="flex min-w-0 items-center gap-2 text-sm">
                <span className="truncate">
                  {f.name || f.vulnclass}
                  {f.severity ? ` · ${SEV_LABEL[f.severity as Severity] ?? f.severity}` : ""}
                </span>
              </CardTitle>
              <div className="flex items-center gap-1">
                {f.report ? <MiniCopy text={f.report} /> : null}
                {f.finding_id ? (
                  <Button asChild size="sm" variant="ghost" title="打开漏洞报告标签（查看/导出/重生成）">
                    <Link
                      href={`/function/findings/detail?id=${encodeURIComponent(f.finding_id)}&context_task=${encodeURIComponent(taskId)}&from=task-report&tab=report`}
                    >
                      报告
                      <ArrowUpRightIcon />
                    </Link>
                  </Button>
                ) : null}
              </div>
            </CardHeader>
            <CardContent className="p-3">
              <div className="text-muted-foreground py-4 text-center text-xs">
                报告以 Word 公文格式交付，点「报告」在漏洞详情页内查看或导出。
              </div>
            </CardContent>
          </Card>
        ))}
      </div>
    );
  }

  return (
    <div className="flex min-w-0 flex-col gap-4">
      <Card>
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 py-3">
          <CardTitle className="flex items-center gap-2 text-sm">
            <FileTextIcon className="size-4" /> 漏洞报告汇总
          </CardTitle>
          <div className="text-muted-foreground flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
            <span>
              共 <b className="text-foreground">{items.length}</b> 个漏洞
            </span>
            <span>
              已有报告 <b className="text-foreground">{withReport}</b>
            </span>
            {SEV_ORDER.filter((s) => counts[s]).map((s) => (
              <span key={s}>
                {SEV_LABEL[s]} <b className="text-foreground">{counts[s]}</b>
              </span>
            ))}
          </div>
        </CardHeader>
        <CardContent className="text-muted-foreground py-0 pb-3 text-[12px]">
          报告已并入漏洞详情页的「报告」标签；导出、重生成请点「报告」进入。
        </CardContent>
      </Card>
      {content}
    </div>
  );
}
