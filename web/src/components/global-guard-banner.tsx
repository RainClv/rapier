"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { AlertTriangle, ShieldAlert, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import type { GlobalGuardStatus } from "@/lib/types";

const DISMISS_KEY = "rapier.guard-banner-dismissed-at";

/**
 * 全局熔断告警横幅：任何页面顶部常驻显示，任务静默停摆时第一时间可见。
 * 熔断是持久状态，重启不恢复，所以只要 tripped 就一直显示，直到管理员解除。
 * 用户可点 × 收起本次提示（记时间；解除后再次熔断会重新出现）。
 */
export function GlobalGuardBanner() {
  const pathname = usePathname();
  // 熔断是引擎级状态，解除入口只在渗透测试平台「系统配置」；审计平台下明确提示需前往该平台。
  const isAudit = pathname === "/codeaudit" || pathname.startsWith("/codeaudit/");
  const [status, setStatus] = React.useState<GlobalGuardStatus | null>(null);
  const [dismissedAt, setDismissedAt] = React.useState<number>(0);
  const [tripAt, setTripAt] = React.useState<number>(0);

  React.useEffect(() => {
    setDismissedAt(Number(getLocalStorageValue(DISMISS_KEY) ?? 0) || 0);
    let live = true;
    const poll = async () => {
      // 未登录（如登录页）时不请求：该接口需认证，避免无谓 401（横幅本来就只对
      // 已登录用户才有意义——熔断影响的是他们的任务）。
      if (!auth.getToken()) {
        setStatus(null);
        return;
      }
      try {
        const s = await api.globalGuard();
        if (!live) return;
        setStatus(s);
        // 从未熔断 → 熔断的那一刻记时间，用于判断"这次熔断是否已被告知过"。
        setTripAt((prev) => {
          if (s.tripped && prev === 0) return Date.now();
          if (!s.tripped) return 0;
          return prev;
        });
      } catch {
        /* 未登录 / 网络抖动：下次 tick 再取，不打扰 */
      }
    };
    void poll();
    const timer = window.setInterval(() => {
      if (!document.hidden) void poll();
    }, 5000);
    return () => {
      live = false;
      window.clearInterval(timer);
    };
  }, []);

  if (!status?.tripped) return null;
  // 用户收起后，若这次熔断发生在收起之前，则保持隐藏；新熔断（tripAt 更新）会重新出现。
  if (dismissedAt > 0 && tripAt > 0 && dismissedAt >= tripAt) return null;

  const dismiss = () => {
    const now = Date.now();
    setDismissedAt(now);
    setLocalStorageValue(DISMISS_KEY, String(now));
  };

  return (
    <div
      role="alert"
      className="border-destructive/50 bg-destructive/10 text-destructive fixed inset-x-0 top-0 z-[100] flex flex-wrap items-center gap-x-3 gap-y-1 border-b px-4 py-2 text-xs shadow-lg backdrop-blur"
    >
      <ShieldAlert className="size-4 shrink-0" />
      <span className="font-semibold">全局紧急熔断已触发</span>
      <span className="text-destructive/90 min-w-0 flex-1">
        <AlertTriangle className="mr-1 inline size-3.5" />
        {status.reason || "原因未注明"}。所有新动作被拦截、在途任务已暂停；解除后任务仍需逐个恢复。
      </span>
      <Button asChild size="sm" variant="outline" className="border-destructive/50 h-7 shrink-0 text-xs">
        <Link href="/system/settings" onClick={dismiss}>
          {isAudit ? "前往渗透平台解除" : "前往解除"}
        </Link>
      </Button>
      <Button
        size="icon-xs"
        variant="ghost"
        className="text-destructive/80 shrink-0"
        aria-label="收起告警"
        onClick={dismiss}
      >
        <X className="size-3.5" />
      </Button>
    </div>
  );
}
