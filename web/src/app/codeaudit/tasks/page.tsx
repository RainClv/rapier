"use client";

import { Suspense } from "react";

import { AuditTasksWorkspace } from "../_components/audit-tasks-workspace";

/** S2 · 任务与进度：以审计任务为一等对象，实时进度 + 候选 + 报告在一屏。
 *  Suspense 是必需的：工作台用 useSearchParams 支持深链（发起审计页/漏洞页 → 某任务）。 */
export default function CodeAuditTasksPage() {
  return (
    <Suspense fallback={<div className="text-muted-foreground py-16 text-center text-sm">加载中…</div>}>
      <AuditTasksWorkspace />
    </Suspense>
  );
}
