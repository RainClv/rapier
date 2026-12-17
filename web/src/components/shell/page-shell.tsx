"use client";

import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

/**
 * PageShell —— 全站唯一的页面骨架，替代各页面自拼的 padding 与视口高度。
 *
 * 三种模式（设计口径见 design/ui-redesign/blueprint/DESIGN-SPEC.md）：
 * - scroll     ：普通列表 / 配置页。滚动交给 MainContent 的唯一滚动容器，页头本身不再 sticky 计算高度。
 * - fullHeight ：全高工作台（对话、任务详情、C2、审计复核）。高度由 flex 撑满，内部再分栏；
 *                页面自己必须保证每个分栏 `min-h-0`，不得再写 `calc(100svh - Xrem)`。
 * - fullBleed  ：自带完整头部分栏的特殊工作台。去掉外壳 padding 与滚动，页面接管全部空间。
 *
 * 之所以要 `data-content-padding="false"`：MainContent 用 `has-data-[content-padding=false]:p-0`
 * 统一关内边距，页面不必知道外壳的具体 padding 值。
 */
export type PageShellMode = "scroll" | "fullHeight" | "fullBleed";

export function PageShell({
  mode = "scroll",
  className,
  children,
}: {
  mode?: PageShellMode;
  className?: string;
  children: ReactNode;
}) {
  const flush = mode !== "scroll";

  return (
    <div
      data-content-padding={flush ? "false" : undefined}
      data-page-shell={mode}
      className={cn(
        "flex min-w-0 flex-col",
        // 普通页：外壳滚动容器负责纵向滚动，内容自然撑高。
        //
        // 这里必须是 [flex:1_0_auto]，不能是 flex-1（= flex:1 1 0%）：外壳位于
        // MainContent 的唯一滚动容器里，basis=0 会把外壳高度钉死在视口高，内容一
        // 超出，所有子卡片作为可压缩 flex 项被等比压扁，Card 自带的 overflow-hidden
        // 再把被压掉的部分裁掉——总览页的「LLM Token 消耗」塌成 32px 标题条、
        // 「任务」表塌成 0px 就是这么来的。basis=auto + shrink=0：短页面仍撑满视口，
        // 长页面按内容长高并交给外壳滚动。
        mode === "scroll" && "gap-4 [flex:1_0_auto]",
        // 全高页：不许出现纵向滚动条，滚动只发生在页面内部的分栏里。
        mode === "fullHeight" && "h-full overflow-hidden",
        mode === "fullBleed" && "h-full overflow-hidden p-0",
        className,
      )}
    >
      {children}
    </div>
  );
}

/** 页面内唯一滚动区。全高页面里每个需要独立滚动的分栏都用它包一层，避免嵌套滚动条。 */
export function PageScrollArea({ className, children, ...props }: React.ComponentProps<"div">) {
  return (
    <div className={cn("min-h-0 flex-1 overflow-y-auto overflow-x-hidden", className)} {...props}>
      {children}
    </div>
  );
}

/** 全高页面里的固定工具条 / 输入条：不参与滚动。 */
export function PageFixedBar({ className, children, ...props }: React.ComponentProps<"div">) {
  return (
    <div className={cn("shrink-0", className)} {...props}>
      {children}
    </div>
  );
}
