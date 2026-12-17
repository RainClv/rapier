"use client";

import type { ReactNode } from "react";

import { SearchIcon, XIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/**
 * FilterBar —— 列表页的筛选轨。
 *
 * 规则（来自设计验收）：
 * - 桌面单行不换行，搜索框吸收剩余宽度；窄屏允许换行但不允许横向溢出。
 * - 已应用的筛选必须显式可见（AppliedFilter），并能一键清除——不让用户猜哪几个下拉框在生效。
 */
export function FilterBar({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cn("flex min-w-0 shrink-0 flex-wrap items-center gap-2", className)}>{children}</div>;
}

/** 筛选轨里的搜索框：与工具条其它控件同高（h-8），占满剩余宽度。 */
export function FilterSearch({
  value,
  onChange,
  placeholder = "搜索…",
  className,
  onClear,
}: {
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  className?: string;
  onClear?: () => void;
}) {
  return (
    <div
      className={cn(
        "border-input bg-background focus-within:border-ring focus-within:ring-ring/30 flex h-8 min-w-0 flex-1 items-center gap-2 rounded-md border px-2.5 focus-within:ring-2",
        className,
      )}
    >
      <SearchIcon className="text-muted-foreground size-3.5 shrink-0" />
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="min-w-0 flex-1 bg-transparent text-xs outline-none placeholder:text-muted-foreground/70"
      />
      {value ? (
        <button
          type="button"
          aria-label="清除搜索"
          onClick={() => (onClear ? onClear() : onChange(""))}
          className="text-muted-foreground hover:text-foreground shrink-0"
        >
          <XIcon className="size-3.5" />
        </button>
      ) : null}
    </div>
  );
}

/** 已生效的筛选条件：可点 × 移除，表示「它现在真的在过滤」。 */
export function AppliedFilter({ label, value, onRemove }: { label: string; value?: string; onRemove: () => void }) {
  return (
    <span className="border-primary/35 bg-primary/10 text-foreground inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md border px-2 text-xs">
      <span className="text-muted-foreground">{label}</span>
      {value ? <span className="max-w-32 truncate font-medium">{value}</span> : null}
      <button
        type="button"
        aria-label={`移除筛选 ${label}`}
        onClick={onRemove}
        className="text-muted-foreground hover:text-foreground"
      >
        <XIcon className="size-3" />
      </button>
    </span>
  );
}

/** 筛选轨右侧的一键清除；没有生效条件时调用方应直接不渲染。 */
export function ClearFiltersButton({ onClick, children }: { onClick: () => void; children?: ReactNode }) {
  return (
    <Button variant="ghost" size="sm" className="h-8 text-xs" onClick={onClick}>
      {children ?? "清除筛选"}
    </Button>
  );
}
