"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { useRouter } from "next/navigation";

import { MainContent } from "@/app/(main)/_components/main-content";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { auth } from "@/lib/auth";
import { getClientCookie } from "@/lib/cookie.client";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { cn } from "@/lib/utils";

import { AuditSidebar } from "./audit-sidebar";

/**
 * 代码审计模式的独立工作台外壳（client）。
 * 拥有自己的侧栏（审计会话/发现/配置），不加载渗透测试的 AppSidebar / 任务上下文 /
 * 渗透导航组。两套工作台只通过侧栏的模式切换或登录后的模式选择互相进入。
 *
 * metadata（标签标题）由父级 Server Component 的 layout.tsx 导出，Next 原生管理 head。
 */
export function CodeAuditShell({ children }: Readonly<{ children: ReactNode }>) {
  const router = useRouter();
  const [authed, setAuthed] = React.useState(false);

  React.useEffect(() => {
    const token = auth.getToken();
    if (!token || !auth.isTokenUsable(token)) {
      auth.clearToken();
      router.replace("/login");
      return;
    }
    if (auth.getCurrentUser()?.mustChange) {
      router.replace("/change-password");
      return;
    }
    setAuthed(true);
  }, [router]);

  const defaultOpen = typeof document === "undefined" ? true : getClientCookie("sidebar_state") !== "false";
  const variant = PREFERENCE_DEFAULTS.sidebar_variant;
  const collapsible = PREFERENCE_DEFAULTS.sidebar_collapsible;

  if (!authed) return null;

  return (
    <SidebarProvider
      defaultOpen={defaultOpen}
      className="h-svh overflow-hidden"
      style={{ "--sidebar-width": "calc(var(--spacing) * 58)" } as React.CSSProperties}
    >
      <AuditSidebar variant={variant} collapsible={collapsible} />
      <SidebarInset
        className={cn(
          "[html[data-content-layout=centered]_&>*]:mx-auto",
          "[html[data-content-layout=centered]_&>*]:w-full",
          "[html[data-content-layout=centered]_&>*]:max-w-screen-2xl",
          "peer-data-[variant=inset]:border",
          "[--dashboard-header-height:--spacing(12)]",
          "h-svh min-w-0 overflow-hidden",
        )}
      >
        <MainContent>{children}</MainContent>
      </SidebarInset>
    </SidebarProvider>
  );
}
