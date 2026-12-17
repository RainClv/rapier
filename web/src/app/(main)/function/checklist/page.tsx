"use client";

import { useEffect } from "react";

import { useRouter } from "next/navigation";

/**
 * 方法学 Checklist 已并入任务详情（tab「手法覆盖度」）。
 * 它是单个任务的完成度度量，不是全局数据浏览页，所以不再占侧栏入口。
 * 保留该路由只为旧书签不 404——直接跳回任务列表，由用户选一个任务进去看。
 */
export default function ChecklistRedirectPage() {
  const router = useRouter();
  useEffect(() => {
    router.replace("/function/tasks");
  }, [router]);
  return (
    <div className="text-muted-foreground flex min-h-40 items-center justify-center text-sm">
      方法学 Checklist 已并入任务详情，正在跳转…
    </div>
  );
}
