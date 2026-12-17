"use client";

import * as React from "react";

import { Maximize2Icon, Minimize2Icon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Sheet, SheetContent } from "@/components/ui/sheet";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

// 底部详情抽屉：流量 / 漏洞 / 工具执行 / LLM 录制 四处详情共用同一套交互契约——
// 从下方弹出、非模态（背后列表仍可点，换一行即换内容）、宽度与内容区对齐、
// 顶部把手拖拽调高、右上角全屏，拖出来的高度按 storageKey 各自记忆。
const MIN_HEIGHT = 240;
const DEFAULT_HEIGHT = "58dvh";

function readStoredHeight(key: string): number | null {
  try {
    const raw = window.localStorage.getItem(key);
    const n = raw === null ? Number.NaN : Number.parseInt(raw, 10);
    return Number.isFinite(n) && n > 0 ? n : null;
  } catch {
    return null;
  }
}

function writeStoredHeight(key: string, height: number) {
  try {
    window.localStorage.setItem(key, String(Math.round(height)));
  } catch {
    // 无痕模式 / 禁用存储时不可写，忽略即可，不影响拖拽本身。
  }
}

export interface BottomDetailSheetState {
  /** 是否处于全屏态。 */
  expanded: boolean;
  /** 切换全屏；从全屏态拖拽会把高度钉成像素值。 */
  toggleExpanded: () => void;
}

/** 全屏按钮：由调用方摆在头部右侧，与关闭按钮同一行。 */
export function SheetFullscreenButton({ expanded, onToggle }: { expanded: boolean; onToggle: () => void }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          aria-label={expanded ? "退出全屏" : "全屏查看"}
          aria-pressed={expanded}
          onClick={onToggle}
        >
          {expanded ? <Minimize2Icon /> : <Maximize2Icon />}
        </Button>
      </TooltipTrigger>
      <TooltipContent side="bottom">{expanded ? "退出全屏" : "全屏查看"}</TooltipContent>
    </Tooltip>
  );
}

export function BottomDetailSheet({
  open,
  onOpenChange,
  storageKey,
  defaultHeight = DEFAULT_HEIGHT,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** localStorage 键：同一个页面记住自己拖出来的高度，互不干扰。 */
  storageKey: string;
  /** 未拖拽过时的初始高度，默认 58dvh（上方留出三行列表）。 */
  defaultHeight?: string;
  children: (state: BottomDetailSheetState) => React.ReactNode;
}) {
  const [expanded, setExpanded] = React.useState(false);
  const [dragH, setDragH] = React.useState<number | null>(null);
  const [dragging, setDragging] = React.useState(false);
  const dragRef = React.useRef<{ startY: number; startH: number } | null>(null);

  // 把手对辅助技术暴露为 slider：拖动改的是高度值，方向键也必须能改。
  // 静态导出时没有 window，预渲染值用 MIN_HEIGHT 兜底，客户端接管后重算。
  const viewportH = typeof window === "undefined" ? 0 : window.innerHeight;
  const defaultPx = defaultHeight.endsWith("dvh")
    ? Math.round((Number.parseFloat(defaultHeight) / 100) * viewportH)
    : Number.parseFloat(defaultHeight);
  const handleValue = expanded
    ? viewportH || MIN_HEIGHT
    : (dragH ?? (Number.isFinite(defaultPx) ? Math.max(MIN_HEIGHT, defaultPx) : MIN_HEIGHT));

  const resizeBy = (delta: number) => {
    const next = Math.min(Math.max(handleValue + delta, MIN_HEIGHT), viewportH || Number.MAX_SAFE_INTEGER);
    setExpanded(false);
    setDragH(next);
    writeStoredHeight(storageKey, next);
  };

  // 每次打开时恢复该页面记住的高度（放 effect 里读，避免首屏与服务端产物不一致）。
  React.useEffect(() => {
    if (!open) return;
    const stored = readStoredHeight(storageKey);
    if (stored === null) return;
    setDragH(Math.min(Math.max(stored, MIN_HEIGHT), window.innerHeight));
  }, [open, storageKey]);

  const onHandlePointerDown = (event: React.PointerEvent<HTMLDivElement>) => {
    const content = event.currentTarget.parentElement;
    if (!content) return;
    const startH = content.getBoundingClientRect().height;
    dragRef.current = { startY: event.clientY, startH };
    // 从全屏态开始拖时先退出全屏，并把高度钉成当前像素值，避免跳变。
    setExpanded(false);
    setDragH(startH);
    setDragging(true);
    event.currentTarget.setPointerCapture(event.pointerId);
  };
  const onHandlePointerMove = (event: React.PointerEvent<HTMLDivElement>) => {
    const start = dragRef.current;
    if (!start) return;
    const next = start.startH + (start.startY - event.clientY);
    setDragH(Math.min(Math.max(next, MIN_HEIGHT), window.innerHeight));
  };
  const onHandlePointerUp = (event: React.PointerEvent<HTMLDivElement>) => {
    dragRef.current = null;
    setDragging(false);
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    // 记住这次拖到的高度：读实际渲染高度，比累计计算值更贴近最终状态。
    const height = Math.round(event.currentTarget.parentElement?.getBoundingClientRect().height ?? 0);
    if (height > 0) writeStoredHeight(storageKey, height);
  };

  return (
    <Sheet
      open={open}
      modal={false}
      onOpenChange={(next) => {
        if (!next) {
          setExpanded(false);
          // 不重置 dragH：拖出来的高度会记住，下次打开沿用同一高度。
          setDragging(false);
          dragRef.current = null;
        }
        onOpenChange(next);
      }}
    >
      <SheetContent
        side="bottom"
        showOverlay={false}
        onInteractOutside={(event) => {
          // 非模态：点外部不关闭，避免和「点另一行」抢事件。
          event.preventDefault();
        }}
        onOpenAutoFocus={(event) => event.preventDefault()}
        style={{
          // 高度三态：全屏撑满 / 手动拖拽的像素值 / 默认比例。
          height: expanded ? "100dvh" : dragH !== null ? `${dragH}px` : defaultHeight,
          minHeight: expanded ? 0 : MIN_HEIGHT,
          // 记住的像素高度可能在窗口变小后超出视口，这里兜住。
          maxHeight: "100dvh",
        }}
        className={cn(
          // 宽度与内容区对齐：左边缘避开侧边栏，右边缘贴齐内容区。
          "right-[var(--content-right)]! left-[var(--content-left)]! w-auto! max-w-none! gap-0 border-x! border-t! p-0 shadow-2xl",
          expanded ? "rounded-none!" : "rounded-t-xl!",
          dragging && "cursor-row-resize! select-none",
        )}
      >
        {/* 拖动把手 */}
        <div
          role="slider"
          tabIndex={0}
          aria-label="拖动调整详情高度"
          aria-orientation="vertical"
          aria-valuemin={MIN_HEIGHT}
          aria-valuemax={viewportH || MIN_HEIGHT}
          aria-valuenow={handleValue}
          suppressHydrationWarning
          onPointerDown={onHandlePointerDown}
          onPointerMove={onHandlePointerMove}
          onPointerUp={onHandlePointerUp}
          onPointerCancel={onHandlePointerUp}
          onKeyDown={(e) => {
            const step = e.shiftKey ? 64 : 24;
            if (e.key === "ArrowUp") {
              e.preventDefault();
              resizeBy(step);
            } else if (e.key === "ArrowDown") {
              e.preventDefault();
              resizeBy(-step);
            }
          }}
          className="group/handle flex h-3 shrink-0 cursor-row-resize touch-none items-center justify-center"
        >
          <span className="h-1 w-10 rounded-full bg-muted-foreground/30 transition-colors group-hover/handle:bg-muted-foreground/60" />
        </div>
        {children({ expanded, toggleExpanded: () => setExpanded((current) => !current) })}
      </SheetContent>
    </Sheet>
  );
}
