"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { AppSidebar } from "@/app/(main)/_components/sidebar/app-sidebar";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { auth } from "@/lib/auth";
import { getClientCookie } from "@/lib/cookie.client";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { cn } from "@/lib/utils";

import { MainContent } from "./main-content";

/**
 * 渗透测试工作台外壳（client）。
 * metadata（标签标题）由父级 Server Component 的 layout.tsx 导出，Next 原生管理 head。
 */
export function MainShell({ children }: Readonly<{ children: ReactNode }>) {
  // Client-side auth gate — replaces the Next proxy/middleware that static export
  // disables. No token → bounce to /login; render nothing until confirmed so no
  // protected UI (or its API calls) flashes for a logged-out visitor.
  //
  // 与 codeaudit 外壳对齐：这里也校验 token 是否仍可用（未过期）。只判存在会让
  // 过期 token 先进主壳、渲染一圈空壳，再等首个 API 401 才把人踢出去。
  const [authed, setAuthed] = React.useState(false);
  React.useEffect(() => {
    const token = auth.getToken();
    if (!token || !auth.isTokenUsable(token)) {
      // 客户端守卫认为未登录时，必须同时清掉 cookie：否则 proxy.ts 仅凭
      // “cookie 存在”就把我们从 /login 又重定向回主界面，与本守卫来回弹跳
      // 形成无限重定向 → 白屏（cookie 与 localStorage 不一致时触发）。
      auth.clearToken();
      window.location.href = "/login";
      return;
    }
    // 仍在用出厂默认密码 → 先改密。在此拦一道，业务页面就不会先渲染再被
    // 后端 428 打回（否则会闪一下空壳界面）。
    if (auth.getCurrentUser()?.mustChange) {
      window.location.replace("/change-password");
      return;
    }
    setAuthed(true);
  }, []);

  const defaultOpen = typeof document === "undefined" ? true : getClientCookie("sidebar_state") !== "false";
  // 侧栏形态不再提供设置入口，固定用默认值；忽略历史 cookie，避免沿用后无法复位。
  const variant = PREFERENCE_DEFAULTS.sidebar_variant;
  const collapsible = PREFERENCE_DEFAULTS.sidebar_collapsible;

  if (!authed) return null;

  return (
    <SidebarProvider
      defaultOpen={defaultOpen}
      className="h-svh overflow-hidden"
      style={
        {
          // 展开态宽度：从 256px 收窄到 232px。品牌行现在「logo + 名称 + 折叠开关」
          // 不再需要 256px，收窄后导航条目仍能放下「目标 999/999 · 严重 999」这类
          // 最坏情况的任务卡底行，主内容区横向多出 24px。
          "--sidebar-width": "calc(var(--spacing) * 58)",
        } as React.CSSProperties
      }
    >
      <AppSidebar variant={variant} collapsible={collapsible} />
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
