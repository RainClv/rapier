"use client";

// 报告不再是独立页面。旧链接 /function/findings/report 直接转到详情页的「报告」标签，
// 所有参数原样带过去，避免书签与任务侧的既有深链失效。
import * as React from "react";

import { useRouter, useSearchParams } from "next/navigation";

function FindingReportRedirect() {
  const router = useRouter();
  const searchParams = useSearchParams();

  React.useEffect(() => {
    const params = new URLSearchParams(searchParams.toString());
    params.set("tab", "report");
    const qs = params.toString();
    router.replace(`/function/findings/detail${qs ? `?${qs}` : ""}`);
  }, [router, searchParams]);

  return (
    <div className="text-muted-foreground flex flex-1 items-center justify-center p-10 text-sm">正在打开报告…</div>
  );
}

// useSearchParams 必须落在 Suspense 边界内，静态导出才不会报错。
export default function FindingReportPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingReportRedirect />
    </React.Suspense>
  );
}
