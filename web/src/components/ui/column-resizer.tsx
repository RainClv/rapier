"use client";

import * as React from "react";

import { cn } from "@/lib/utils";

// 列宽下限/上限：下限保证表头文字还能看清，上限避免一列把整张表挤没。
export const MIN_COLUMN_WIDTH = 56;
export const MAX_COLUMN_WIDTH = 720;

export type ColumnWidths = Record<string, number>;

function clampWidth(width: number): number {
  if (!Number.isFinite(width)) return MIN_COLUMN_WIDTH;
  return Math.min(Math.max(Math.round(width), MIN_COLUMN_WIDTH), MAX_COLUMN_WIDTH);
}

interface DragState {
  key: string;
  nextKey: string | null; // 右侧相邻可拖列；拖当前列时从它身上扣等量宽度
  pointerId: number;
  startX: number;
  startWidth: number;
  nextStartWidth: number | null;
  col: HTMLTableColElement | null;
  nextCol: HTMLTableColElement | null;
  nextWidth: number | null; // 当前列拖动后的宽度
  nextNextWidth: number | null; // 右邻列调整后的宽度
  raf: number;
  cleanup: () => void;
}

// useResizableColumns 管一组列宽：defaults 是每列默认像素宽（调用方给），
// 用户拖过的结果按 storageKey 记住，刷新/下次打开沿用。
//
// 核心交互（FOFA / Hunter / Excel 同款）：
//   拖动第 N 列右边界时，当前列变宽多少，右邻列就变窄多少（零和），
//   因此左侧所有列、当前列左边界、以及表格左右两端都纹丝不动。
//   这是通过「冻结表格总宽 + 零和调整当前列/右邻列」实现的，不依赖浏览器
//   对 w-full 表格剩余空间的重分配（那会让所有列一起挪）。
export function useResizableColumns(storageKey: string, defaults: ColumnWidths) {
  const [widths, setWidths] = React.useState<ColumnWidths>(defaults);
  const widthsRef = React.useRef(widths);
  widthsRef.current = widths;
  const dragRef = React.useRef<DragState | null>(null);
  const [resizing, setResizing] = React.useState(false);
  const [activeKey, setActiveKey] = React.useState<string | null>(null);

  React.useEffect(() => {
    let saved: ColumnWidths | null = null;
    try {
      const raw = window.localStorage.getItem(storageKey);
      saved = raw ? (JSON.parse(raw) as ColumnWidths) : null;
    } catch {
      saved = null;
    }
    if (!saved) return;
    const next: ColumnWidths = { ...defaults };
    for (const key of Object.keys(defaults)) {
      const value = saved[key];
      if (typeof value === "number" && Number.isFinite(value)) next[key] = clampWidth(value);
    }
    setWidths(next);
    widthsRef.current = next;
  }, [storageKey, defaults]);

  const persist = React.useCallback(
    (next: ColumnWidths) => {
      try {
        window.localStorage.setItem(storageKey, JSON.stringify(next));
      } catch {
        // 无痕模式 / 禁用存储：只是记不住，不影响本次拖拽。
      }
    },
    [storageKey],
  );

  const startResize = React.useCallback(
    (key: string) => (event: React.PointerEvent<HTMLElement>) => {
      if (event.button !== 0) return; // 只响应左键
      dragRef.current?.cleanup(); // 上一次拖拽若未收尾，先清干净
      event.preventDefault();
      event.stopPropagation();

      const handle = event.currentTarget as HTMLElement;
      const cell = handle.closest("th") as HTMLElement | null;
      const row = cell?.parentElement as HTMLElement | null;
      const table = handle.closest("table") as HTMLTableElement | null;
      const colgroup = table?.querySelector("colgroup");
      const cols = colgroup ? (Array.from(colgroup.children) as HTMLTableColElement[]) : [];
      const thIndex = cell && row ? Array.prototype.indexOf.call(row.children, cell) : -1;

      // 冻结表格总宽 + 把所有 <col> 固定为当前实际渲染宽度。
      // 这样列宽完全由 colgroup 决定，浏览器不再把剩余空间重分配给所有列；
      // 拖动时左列才不会跟着动、两端也不会变。
      if (table && !table.dataset.colResizeFrozen) {
        const tableWidth = table.getBoundingClientRect().width;
        table.style.width = `${tableWidth}px`;
        table.dataset.colResizeFrozen = "1";
        const ths = row ? (Array.from(row.children) as HTMLElement[]) : [];
        ths.forEach((th, i) => {
          if (cols[i]) cols[i].style.width = `${th.getBoundingClientRect().width}px`;
        });
      }

      const col = cols[thIndex] ?? null;
      // 右邻表头 -> 它的 resizer(data-column-key) -> key；右邻 <col>。
      // 最后一列没有右邻可扣，无法在「左边界不动」前提下变宽，视为不可拖（调用方不挂把手）。
      const nextTh = row && thIndex >= 0 ? (row.children[thIndex + 1] as HTMLElement | undefined) : undefined;
      // 右邻的 key 可能挂在把手上，也可能直接挂在 <th> 上（最后一列无把手但仍需被扣减/持久化）。
      const nextHandle = nextTh?.querySelector<HTMLElement>("[data-column-key]");
      const nextKey = nextHandle?.dataset.columnKey ?? nextTh?.dataset.columnKey ?? null;
      const nextCol = cols[thIndex + 1] ?? null;

      const startWidth = cell?.getBoundingClientRect().width ?? widthsRef.current[key] ?? MIN_COLUMN_WIDTH;
      const nextStartWidth = nextTh?.getBoundingClientRect().width ?? null;

      const prevCursor = document.body.style.cursor;
      const prevUserSelect = document.body.style.userSelect;
      document.body.style.cursor = "col-resize";
      document.body.style.userSelect = "none";

      setResizing(true);
      setActiveKey(key);

      const drag: DragState = {
        key,
        nextKey,
        pointerId: event.pointerId,
        startX: event.clientX,
        startWidth,
        nextStartWidth,
        col,
        nextCol,
        nextWidth: null,
        nextNextWidth: null,
        raf: 0,
        cleanup: () => {},
      };

      const syncState = () => {
        drag.raf = 0;
        if (dragRef.current !== drag || drag.nextWidth == null) return;
        setWidths((prev) => {
          const next = { ...prev, [drag.key]: drag.nextWidth as number };
          if (drag.nextKey && drag.nextNextWidth != null) next[drag.nextKey] = drag.nextNextWidth as number;
          return next;
        });
      };

      const onMove = (e: PointerEvent) => {
        if (dragRef.current !== drag || e.pointerId !== drag.pointerId) return;
        e.preventDefault();
        const delta = e.clientX - drag.startX;
        let current = clampWidth(drag.startWidth + delta);
        let realDelta = current - drag.startWidth;

        // 零和：右邻列扣掉 realDelta；右邻列撞到上/下限时，反推当前列只能变这么多。
        if (drag.nextStartWidth != null && drag.nextCol) {
          const clampedNext = clampWidth(drag.nextStartWidth - realDelta);
          realDelta = drag.nextStartWidth - clampedNext;
          current = clampWidth(drag.startWidth + realDelta);
          drag.nextCol.style.width = `${clampedNext}px`;
          drag.nextNextWidth = clampedNext;
        }
        if (drag.col) drag.col.style.width = `${current}px`;
        drag.nextWidth = current;
        if (!drag.raf) drag.raf = window.requestAnimationFrame(syncState);
      };

      const onEnd = () => {
        if (dragRef.current !== drag) return;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onEnd);
        window.removeEventListener("pointercancel", onEnd);
        window.removeEventListener("blur", onEnd);
        if (drag.raf) {
          window.cancelAnimationFrame(drag.raf);
          drag.raf = 0;
        }
        document.body.style.cursor = prevCursor;
        document.body.style.userSelect = prevUserSelect;

        const finalWidth = drag.nextWidth;
        const finalNextWidth = drag.nextNextWidth;
        dragRef.current = null;
        setResizing(false);
        setActiveKey(null);
        if (finalWidth != null) {
          setWidths((prev) => {
            const next = { ...prev, [drag.key]: finalWidth };
            if (drag.nextKey && finalNextWidth != null) next[drag.nextKey] = finalNextWidth;
            widthsRef.current = next;
            persist(next);
            return next;
          });
        }
      };
      drag.cleanup = onEnd;
      dragRef.current = drag;

      window.addEventListener("pointermove", onMove, { passive: false });
      window.addEventListener("pointerup", onEnd);
      window.addEventListener("pointercancel", onEnd);
      window.addEventListener("blur", onEnd);
    },
    [persist],
  );

  const resetColumn = React.useCallback(
    (key: string) => () => {
      setWidths((prev) => {
        const next = { ...prev, [key]: defaults[key] ?? MIN_COLUMN_WIDTH };
        widthsRef.current = next;
        persist(next);
        return next;
      });
    },
    [defaults, persist],
  );

  // 直接设置某一列宽度（列宽菜单的数字输入用）：写入状态并落盘，双击/拖拽共用同一份偏好。
  const setColumnWidth = React.useCallback(
    (key: string, width: number) => {
      const nextWidth = clampWidth(width);
      setWidths((prev) => {
        const next = { ...prev, [key]: nextWidth };
        widthsRef.current = next;
        persist(next);
        return next;
      });
    },
    [persist],
  );

  // 光标交给 body 全局控制，这里只负责拖动时禁选中，避免 cursor 残留。
  const tableClassName = resizing ? "select-none" : undefined;

  return { widths, startResize, resetColumn, setColumnWidth, resizing, activeKey, tableClassName };
}

// ColumnResizer 是表头右边缘那道把手：命中区 16px。
// columnKey 供 hook识别右邻列（零和拖动）；data-column-key 写在 DOM 上供相邻查找。
export function ColumnResizer({
  label,
  columnKey,
  active = false,
  width,
  onPointerDown,
  onDoubleClick,
}: {
  label: string;
  columnKey: string;
  active?: boolean;
  width?: number;
  onPointerDown: React.PointerEventHandler<HTMLElement>;
  onDoubleClick: React.MouseEventHandler<HTMLElement>;
}) {
  return (
    // biome-ignore lint/a11y/useSemanticElements: 分隔条用 span + role=separator，避免在表头里嵌 button 抢走排序点击。
    <span
      data-column-key={columnKey}
      role="separator"
      aria-orientation="vertical"
      aria-label={label}
      title="左右拖动调整列宽，双击恢复默认"
      onPointerDown={onPointerDown}
      onDoubleClick={onDoubleClick}
      onClick={(event) => event.stopPropagation()}
      className="group/resize absolute inset-y-0 -right-1 z-20 flex w-4 cursor-col-resize touch-none items-center justify-center select-none"
    >
      <span
        className={cn(
          "absolute inset-y-2 left-1/2 w-px -translate-x-1/2 rounded-full bg-border/80 transition-all duration-150",
          "group-hover/resize:w-0.5 group-hover/resize:bg-primary/80",
          active && "w-0.5 bg-primary shadow-[0_0_10px_1px_color-mix(in_oklch,var(--primary)_70%,transparent)]",
        )}
      />
      <span
        className={cn(
          "relative z-10 size-2 rounded-full border border-border bg-card opacity-0 shadow-sm transition-all duration-150",
          "group-hover/resize:opacity-100 group-hover/resize:border-primary/60",
          active && "scale-110 border-primary bg-primary opacity-100",
        )}
      />
      {active && width != null && (
        <span className="pointer-events-none absolute top-full left-1/2 z-30 mt-1 -translate-x-1/2 rounded bg-primary px-1.5 py-0.5 font-mono text-[12px] font-medium text-primary-foreground shadow-md tabular-nums">
          {Math.round(width)}px
        </span>
      )}
    </span>
  );
}
