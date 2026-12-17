"use client";

import type { ReactNode } from "react";

import { usePathname } from "next/navigation";

import { SidebarTrigger } from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { cn } from "@/lib/utils";

// 自带完整头部与分栏的页面：不再叠加外壳 padding / 滚动容器，由页面自己接管。
// 判断用前缀而不是精确相等——开 trailingSlash 时列表页 pathname 会带尾斜杠。
const FULL_BLEED_PREFIXES = ["/function/tasks/detail"];

function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  const normalized = p.replace(/\/+$/, "");
  return FULL_BLEED_PREFIXES.some((prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`));
}

/**
 * 内容区外壳。
 *
 * **桌面端没有顶栏**。原先那条 48px 横带依次装过：搜索框、版本号、新版本提示、
 * 界面偏好齿轮、主题切换、头像菜单，最后只剩一个侧栏开关——开关现在也移进了
 * 侧栏品牌行，横带已无内容可放，留着只是白占一条高度，所以整条撤掉。
 *
 * **移动端仍保留一条窄条**：手机上侧栏是个 Sheet，收起后完全不可见，没有这条
 * 就再也打不开导航。只在 `md` 以下渲染，桌面上不存在。
 *
 * **滚动归属**：外壳从 `body` 手里接管滚动——固定视口 + 唯一滚动容器，页面不再
 * 各自写 `calc(100svh - Xrem)`。`PageShell mode="fullHeight"` 的页面通过
 * `data-content-padding="false"` 关掉 padding 与滚动，把高度透传给自己的分栏。
 */
export function MainContent({ children }: { children: ReactNode }) {
  const pathname = usePathname();

  if (isFullBleed(pathname)) {
    return <>{children}</>;
  }

  return (
    <>
      <header
        className={cn(
          "app-topbar flex h-11 shrink-0 items-center gap-2 border-b px-4 md:hidden",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/50 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
        )}
      >
        <SidebarTrigger className="-ml-1.5" />
        <span className="font-semibold text-sm tracking-tight">{APP_CONFIG.name}</span>
      </header>
      <div
        className={cn(
          // 唯一滚动容器：p-4 / md:p-6 是外壳内边距，页面不得再叠一层同样的值。
          "flex min-h-0 min-w-0 flex-1 flex-col overflow-y-auto overflow-x-hidden p-4 md:p-6",
          // 全高工作台：关 padding、关滚动，高度一路透传到页面分栏。
          "has-data-[content-padding=false]:overflow-hidden has-data-[content-padding=false]:p-0",
          "md:has-data-[content-padding=false]:overflow-hidden md:has-data-[content-padding=false]:p-0",
        )}
      >
        {children}
      </div>
    </>
  );
}
