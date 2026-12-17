"use client";

import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

/**
 * PageHeader —— 全站统一的页头。
 *
 * 收敛此前 5 种页头规格（text-base / text-lg / text-xl / text-2xl / 带发光图标盒）：
 * 标题 16px 600、作用域徽标、副标题 12px、右侧操作区在窄屏自动换行。
 *
 * `scope` 是本次重设计的核心：任何时候都能看出当前页作用于「全局」还是某个任务。
 */
export function PageHeader({
  title,
  description,
  scope,
  actions,
  icon,
  tabs,
  className,
  sticky = false,
}: {
  title: ReactNode;
  description?: ReactNode;
  /** 「全局」「任务 #17」「审计作用域」——不给就不渲染徽标，但调用方应尽量给。 */
  scope?: ReactNode;
  /** 右侧操作区。约定：一屏只放一个主操作。 */
  actions?: ReactNode;
  /** 可选的前置图标（不发光、不做装饰盒）。 */
  icon?: ReactNode;
  /** 页头下方紧贴的页签/分段控件，随页头一起固定。 */
  tabs?: ReactNode;
  className?: string;
  sticky?: boolean;
}) {
  return (
    <div
      className={cn(
        "flex shrink-0 flex-col gap-2",
        sticky && "sticky top-0 z-20 -mx-4 border-b bg-background/95 px-4 py-2 backdrop-blur md:-mx-6 md:px-6",
        className,
      )}
    >
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="flex min-w-0 flex-1 items-start gap-2">
          {icon ? <span className="text-muted-foreground mt-0.5 shrink-0 [&_svg]:size-4">{icon}</span> : null}
          <div className="min-w-0">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <h1 className="truncate font-semibold text-foreground text-lg leading-tight tracking-tight">{title}</h1>
              {scope ? (
                <span className="text-muted-foreground inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 font-mono text-[12px] uppercase leading-none tracking-wide">
                  {scope}
                </span>
              ) : null}
            </div>
            {description ? (
              <p className="text-muted-foreground mt-1 max-w-3xl text-xs leading-relaxed">{description}</p>
            ) : null}
          </div>
        </div>
        {actions ? <div className="flex shrink-0 flex-wrap items-center justify-end gap-2">{actions}</div> : null}
      </div>
      {tabs ? <div className="-mb-2 min-w-0">{tabs}</div> : null}
    </div>
  );
}
