"use client";

import * as React from "react";

import { ChevronDownIcon, InfoIcon, type LucideIcon, SearchIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";

/**
 * 设置类页面的共享版式积木（cyber-neon 皮肤下使用）。
 *
 * 只负责「信息怎么摆」，不碰任何业务状态与保存逻辑。三页（系统配置、通知推送、
 * 日志）共用这一套壳，各自往里填真实字段即可。
 *
 *   SettingsToolbar   页头状态行：读取状态 + 搜索 + 待保存计数 + 保存全部
 *   SettingsNav       长页面的分组索引
 *   SettingsSection   按主题分组，一行小标题 + 两列网格
 *   SettingsCard      统一卡片壳：图标 + 标题 + 状态 + ⓘ + 主操作
 *   SettingsSwitchRow 左说明右开关
 *   SettingsInputRow  输入框 + 保存按钮
 *   SettingsCollapse  默认收起的数据看板壳（压缩账本这类「看数据」区块）
 */

/** 状态徽标：把「现在到底是开还是关」放到标题旁边，而不是埋在一段灰字里。 */
export function SettingsStatus({
  text,
  on,
  tone,
}: {
  text: React.ReactNode;
  on?: boolean;
  tone?: "on" | "off" | "warn" | "pending";
}) {
  const resolved = tone ?? (on ? "on" : "off");
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center gap-1.5 rounded-full px-1.5 py-0.5 text-[12px] leading-none font-medium ring-1 ring-inset",
        resolved === "on" && "bg-emerald-500/10 text-tone-green ring-emerald-600/20 dark:text-emerald-400",
        resolved === "off" && "bg-muted text-muted-foreground ring-border",
        resolved === "warn" && "bg-amber-500/10 text-tone-amber ring-amber-600/20 dark:text-amber-400",
        resolved === "pending" && "bg-primary/10 text-primary ring-primary/20",
      )}
    >
      <span
        className={cn(
          "size-1.5 rounded-full",
          resolved === "on" && "bg-emerald-500",
          resolved === "off" && "bg-muted-foreground/40",
          resolved === "warn" && "bg-amber-500",
          resolved === "pending" && "bg-primary",
        )}
      />
      {text}
    </span>
  );
}

/**
 * 页头状态行。
 *
 * 「读取状态」用圆点说话，不额外占一行；搜索只过滤本页卡片，不碰数据；
 * 待保存计数来自调用方对输入框 draft 的比对，保存全部调用已有的保存函数。
 */
export function SettingsToolbar({
  query,
  onQueryChange,
  loading,
  loadError,
  dirtyCount,
  onSaveAll,
  saving,
  placeholder = "搜索配置项…",
  leading,
}: {
  query: string;
  onQueryChange: (v: string) => void;
  loading?: boolean;
  loadError?: string | null;
  dirtyCount?: number;
  onSaveAll?: () => void;
  saving?: boolean;
  placeholder?: string;
  /** 放在工具栏最左侧的页头内容（标题等），用于把页头压成一行。 */
  leading?: React.ReactNode;
}) {
  const hasLeading = Boolean(leading);
  return (
    <div className="border-border/70 bg-muted/20 flex flex-wrap items-center gap-2 rounded-lg border px-2 py-1.5">
      {hasLeading && <div className="mr-auto min-w-0">{leading}</div>}
      <span
        className={cn(
          "inline-flex shrink-0 items-center gap-1.5 text-[12px]",
          loadError ? "text-destructive" : loading ? "text-muted-foreground" : "text-tone-green",
        )}
        title={loadError ?? undefined}
      >
        <span
          className={cn(
            "size-1.5 rounded-full",
            loadError ? "bg-destructive" : loading ? "animate-pulse bg-muted-foreground/50" : "bg-emerald-500",
          )}
        />
        {loadError ? "读取失败" : loading ? "读取中" : "已读取"}
      </span>

      <div className={cn("relative min-w-40", hasLeading ? "w-56" : "flex-1")}>
        <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
        <Input
          value={query}
          onChange={(e) => onQueryChange(e.target.value)}
          placeholder={placeholder}
          aria-label="搜索配置项"
          className="h-7 pl-8 text-xs"
        />
      </div>

      {!!dirtyCount && <span className="text-tone-amber shrink-0 text-[12px]">待保存 {dirtyCount}</span>}
      {onSaveAll && (
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={onSaveAll}
          disabled={!dirtyCount || Boolean(saving) || Boolean(loadError)}
          className="h-7 shrink-0 text-xs"
        >
          {saving ? "保存中…" : "保存全部"}
        </Button>
      )}
    </div>
  );
}

type NavItem = { id: string; label: string };

/** 跟踪当前滚到哪个分组：横排/竖排共用，判定线由 variant 决定。 */
function useActiveSection(items: NavItem[], line: number) {
  const [activeId, setActiveId] = React.useState<string | undefined>(items[0]?.id);
  React.useEffect(() => {
    let raf = 0;
    const update = () => {
      let current = items[0]?.id;
      for (const item of items) {
        const el = document.getElementById(item.id);
        if (el && el.getBoundingClientRect().top <= line) current = item.id;
      }
      if (window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 4) {
        current = items[items.length - 1]?.id;
      }
      setActiveId(current);
    };
    const schedule = () => {
      cancelAnimationFrame(raf);
      raf = requestAnimationFrame(update);
    };
    update();
    window.addEventListener("scroll", schedule, { passive: true });
    window.addEventListener("resize", schedule);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("scroll", schedule);
      window.removeEventListener("resize", schedule);
    };
  }, [items, line]);
  return activeId;
}

/** 顶部横排吸顶导航（默认，兼容原有调用）。 */
function SettingsNavHorizontal({ items }: { items: NavItem[] }) {
  const activeId = useActiveSection(items, 160);
  const anchorRef = React.useRef<HTMLDivElement>(null);
  const [barStyle, setBarStyle] = React.useState<React.CSSProperties>({});

  // 内容区外层是滚动容器，sticky 会被困在里面；这里量出占位块的页面坐标，
  // 让导航条以 fixed 贴到视口顶部，同时随侧栏折叠/窗口变化重新对齐。
  React.useEffect(() => {
    const sync = () => {
      const anchor = anchorRef.current;
      if (!anchor) return;
      const rect = anchor.getBoundingClientRect();
      const left = rect.left + window.scrollX;
      const width = rect.width;
      setBarStyle((prev) => (prev.left === left && prev.width === width ? prev : { left, width }));
    };
    sync();
    const parent = anchorRef.current?.parentElement;
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(sync);
    if (observer && parent) observer.observe(parent);
    window.addEventListener("resize", sync);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", sync);
    };
  }, []);

  return (
    <div ref={anchorRef} className="h-11">
      <nav
        aria-label="配置分组"
        className="fixed top-11 z-30 flex flex-wrap items-center gap-1.5 border-border/70 border-b bg-background/90 px-1 py-2 backdrop-blur md:top-0"
        style={barStyle}
      >
        {items.map((item) => {
          const active = item.id === activeId;
          return (
            <a
              key={item.id}
              href={`#${item.id}`}
              aria-current={active ? "location" : undefined}
              className={cn(
                "rounded-full border px-2.5 py-1 text-xs transition-colors",
                active
                  ? "border-primary/40 bg-primary/10 text-foreground ring-1 ring-primary/20 ring-inset"
                  : "border-border/70 bg-muted/30 text-foreground/70 hover:border-border hover:bg-muted hover:text-foreground",
              )}
            >
              {item.label}
            </a>
          );
        })}
      </nav>
    </div>
  );
}

/** 左侧竖排分组索引：把顶部空间还给内容。
 *  外层 overflow-x-hidden 会困住 sticky，这里量出占位块的页面横坐标，
 *  让导航以 fixed 贴住视口左侧，随侧栏折叠/窗口变化重新对齐。 */
function SettingsNavVertical({ items }: { items: NavItem[] }) {
  const activeId = useActiveSection(items, 120);
  const anchorRef = React.useRef<HTMLDivElement>(null);
  const [left, setLeft] = React.useState<number | null>(null);

  React.useEffect(() => {
    const sync = () => {
      const anchor = anchorRef.current;
      if (!anchor) return;
      setLeft(anchor.getBoundingClientRect().left + window.scrollX);
    };
    sync();
    const parent = anchorRef.current?.parentElement;
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(sync);
    if (observer && parent) observer.observe(parent);
    window.addEventListener("resize", sync);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", sync);
    };
  }, []);

  return (
    <div ref={anchorRef}>
      <nav
        aria-label="配置分组"
        className="fixed top-6 z-30 flex flex-col gap-0.5"
        style={left === null ? undefined : { left }}
      >
        {items.map((item) => {
          const active = item.id === activeId;
          return (
            <a
              key={item.id}
              href={`#${item.id}`}
              aria-current={active ? "location" : undefined}
              className={cn(
                "bg-background/90 border-l-2 py-1 pl-2.5 text-xs transition-colors",
                active
                  ? "border-primary bg-primary/5 text-foreground font-medium"
                  : "border-transparent text-muted-foreground hover:border-border hover:text-foreground",
              )}
            >
              {item.label}
            </a>
          );
        })}
      </nav>
    </div>
  );
}

/** 分组索引：横排吸顶（默认）或左侧竖排。 */
export function SettingsNav({
  items,
  variant = "horizontal",
}: {
  items: NavItem[];
  variant?: "horizontal" | "vertical";
}) {
  return variant === "vertical" ? <SettingsNavVertical items={items} /> : <SettingsNavHorizontal items={items} />;
}

/**
 * 配置分组导航：一组互斥的分类，点哪个只显示对应面板（切换面板，不滚动堆叠）。
 * 横版 = 顶部分段 Tab；竖版 = 左侧分组栏（sticky）。带图标、计数徽标、语义色。
 */
export function SettingsTabs({
  tabs,
  active,
  onChange,
  variant = "horizontal",
}: {
  tabs: { id: string; label: string; icon?: LucideIcon; count?: number }[];
  active: string;
  onChange: (id: string) => void;
  variant?: "horizontal" | "vertical";
}) {
  const vertical = variant === "vertical";
  return (
    <div
      role="tablist"
      aria-label="配置分组"
      aria-orientation={vertical ? "vertical" : "horizontal"}
      className={cn(
        "border-border/70 bg-muted/20 flex gap-1 rounded-lg border p-1",
        vertical ? "sticky top-0 flex-row overflow-x-auto md:flex-col md:overflow-visible" : "flex-wrap items-center",
      )}
    >
      {tabs.map((tab) => {
        const Icon = tab.icon;
        const selected = tab.id === active;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={selected}
            onClick={() => onChange(tab.id)}
            title={vertical ? tab.label : undefined}
            className={cn(
              "inline-flex min-w-0 items-center gap-2 rounded-md text-xs font-medium whitespace-nowrap transition-all",
              vertical ? "shrink-0 justify-start px-2.5 py-2 md:w-full" : "px-2.5 py-1.5",
              selected
                ? vertical
                  ? "bg-primary/10 text-foreground ring-primary/25 ring-1 ring-inset"
                  : "bg-primary/10 text-foreground ring-primary/25 ring-1 ring-inset"
                : "text-muted-foreground hover:bg-muted hover:text-foreground",
            )}
          >
            {Icon && <Icon className={cn("size-4 shrink-0", selected && "text-primary")} />}
            <span className="min-w-0 truncate">{tab.label}</span>
            {typeof tab.count === "number" && tab.count > 0 && (
              <span
                className={cn(
                  "rounded px-1 text-[12px] leading-4 tabular-nums",
                  vertical ? "ml-auto" : "",
                  selected ? "bg-primary/20 text-foreground" : "bg-muted text-muted-foreground",
                )}
              >
                {tab.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

/** 分组标题：一行小标题 + 右侧说明 + 一条延伸到底的细线。 */
export function SettingsSection({
  id,
  title,
  description,
  children,
  className,
  stack = true,
}: {
  id?: string;
  title: string;
  description?: string;
  children: React.ReactNode;
  className?: string;
  /** 默认单列堆叠：两列并排会让高矮不一的卡片下方留出大块空白。 */
  stack?: boolean;
}) {
  return (
    <section id={id} className={cn("scroll-mt-40 flex flex-col gap-2 md:scroll-mt-32", className)}>
      <div className="flex items-center gap-2">
        <h2 className="text-foreground/80 shrink-0 text-[13px] font-semibold tracking-wide">{title}</h2>
        <span className="bg-border/70 h-px flex-1" />
        {description && <span className="text-muted-foreground/80 shrink-0 text-[12px]">{description}</span>}
      </div>
      <div className={cn("grid items-start gap-2.5", stack ? "grid-cols-1" : "lg:grid-cols-2")}>{children}</div>
    </section>
  );
}

/**
 * 统一卡片壳。
 *
 * summary 是常驻的一句话；原文里那些边界条件、生效时机、注意事项全部收进
 * details，点右上角 ⓘ 才展开——信息不丢，但默认不占版面。
 */
export function SettingsCard({
  icon: Icon,
  title,
  summary,
  meta,
  effective,
  details,
  action,
  status,
  children,
  className,
  contentClassName,
  danger = false,
}: {
  icon?: LucideIcon;
  title: string;
  summary?: React.ReactNode;
  /** 当前值等元数据，显示在标题区下方的浅色条里。 */
  meta?: React.ReactNode;
  /** 生效时机：如「即时生效」「下次运行生效」「需重启」。 */
  effective?: string;
  details?: React.ReactNode;
  action?: React.ReactNode;
  status?: { text: React.ReactNode; on?: boolean; tone?: "on" | "off" | "warn" | "pending" };
  children?: React.ReactNode;
  className?: string;
  contentClassName?: string;
  /** 危险操作卡片（熔断、清除数据）用红色弱边框与图标底提示。 */
  danger?: boolean;
}) {
  const [open, setOpen] = React.useState(false);
  const detailsId = React.useId();

  return (
    <Card size="sm" className={cn("gap-2", danger && "border-destructive/30 bg-destructive/[0.02]", className)}>
      <div className="flex items-start gap-2.5 px-(--card-spacing)">
        {Icon && (
          <span
            className={cn(
              "mt-0.5 grid size-7 shrink-0 place-items-center rounded-md ring-1 ring-inset",
              danger
                ? "bg-destructive/10 text-destructive ring-destructive/15"
                : "bg-muted/70 text-muted-foreground ring-foreground/5",
            )}
          >
            <Icon className="size-4" />
          </span>
        )}
        <div className="min-w-0 flex-1">
          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
            <h3 className="text-foreground min-w-0 truncate text-sm font-semibold">{title}</h3>
            {status && <SettingsStatus {...status} />}
          </div>
          {summary && <p className="text-muted-foreground mt-1 text-xs leading-relaxed">{summary}</p>}
        </div>
        {(details ?? action) && (
          <div className="flex shrink-0 items-center gap-1">
            {details && (
              <Button
                type="button"
                variant="ghost"
                size="icon-xs"
                aria-expanded={open}
                aria-controls={detailsId}
                aria-label={open ? "收起详细说明" : "详细说明"}
                title={open ? "收起详细说明" : "详细说明"}
                onClick={() => setOpen((v) => !v)}
                className={cn("text-muted-foreground hover:text-foreground", open && "bg-muted text-foreground")}
              >
                <InfoIcon />
              </Button>
            )}
            {action}
          </div>
        )}
      </div>

      {/* 用 || 而非 ??：meta/effective 为空串或 false 时也视为「无附加信息」，不该渲染空条。 */}
      {/* biome-ignore lint/nursery/useNullishCoalescing: 这里的 falsy 判断是刻意的，改成 ?? 会渲染空提示条 */}
      {(meta || effective) && (
        <div className="text-muted-foreground mx-(--card-spacing) flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-dashed px-2 py-1.5 text-[12px]">
          {meta}
          {effective && (
            <span className="inline-flex items-center gap-1">
              <span className="text-muted-foreground/70">生效：</span>
              <span className="text-foreground/80">{effective}</span>
            </span>
          )}
        </div>
      )}

      {details && open && (
        <div id={detailsId} className="px-(--card-spacing)">
          <div className="border-border/60 bg-muted/40 text-muted-foreground space-y-1.5 rounded-md border p-2.5 text-xs leading-relaxed">
            {details}
          </div>
        </div>
      )}

      {children && (
        <div className={cn("flex flex-col gap-2.5 px-(--card-spacing) pt-0.5", contentClassName)}>{children}</div>
      )}
    </Card>
  );
}

/** 左说明右控件的开关行。 */
export function SettingsSwitchRow({
  id,
  label,
  description,
  checked,
  onCheckedChange,
  disabled,
  className,
}: {
  id: string;
  label: React.ReactNode;
  description?: React.ReactNode;
  checked: boolean;
  onCheckedChange: (v: boolean) => void;
  disabled?: boolean;
  className?: string;
}) {
  return (
    <div className={cn("flex items-center justify-between gap-2", className)}>
      <div className="min-w-0">
        <label htmlFor={id} className="text-sm leading-snug">
          {label}
        </label>
        {description && <p className="text-muted-foreground mt-0 text-[12px] leading-snug">{description}</p>}
      </div>
      <Switch id={id} checked={checked} onCheckedChange={onCheckedChange} disabled={disabled} className="shrink-0" />
    </div>
  );
}

/** 输入框 + 保存按钮的标准行。 */
export function SettingsInputRow({
  id,
  value,
  onValueChange,
  placeholder,
  type = "text",
  onSave,
  saving = false,
  disabled = false,
  saveLabel = "保存",
  saveVariant = "outline",
  hint,
  inputClassName,
  className,
  children,
}: {
  id?: string;
  value: string;
  onValueChange: (v: string) => void;
  placeholder?: string;
  type?: React.HTMLInputTypeAttribute;
  onSave?: () => void;
  saving?: boolean;
  disabled?: boolean;
  saveLabel?: string;
  saveVariant?: "default" | "secondary" | "outline";
  hint?: React.ReactNode;
  inputClassName?: string;
  className?: string;
  children?: React.ReactNode;
}) {
  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <div className="flex flex-wrap items-center gap-2">
        <Input
          id={id}
          type={type}
          autoComplete="off"
          spellCheck={false}
          placeholder={placeholder}
          value={value}
          disabled={disabled}
          onChange={(e) => onValueChange(e.target.value)}
          className={cn("min-w-40 flex-1 font-mono text-sm", inputClassName)}
        />
        {children}
        {onSave && (
          <Button
            type="button"
            variant={saveVariant}
            onClick={onSave}
            disabled={saving ? true : disabled}
            className="shrink-0"
          >
            {saving ? "保存中…" : saveLabel}
          </Button>
        )}
      </div>
      {hint && <p className="text-muted-foreground text-[12px] leading-snug">{hint}</p>}
    </div>
  );
}

/**
 * 默认收起的数据看板壳。
 * 「看数据」的内容（统计 + 明细表）不该混在配置流里，默认折叠，展开也不影响其它卡片。
 */
export function SettingsCollapse({
  id,
  title,
  hint,
  children,
  className,
  defaultOpen = false,
  bare = false,
}: {
  id?: string;
  title: string;
  hint?: string;
  children: React.ReactNode;
  className?: string;
  defaultOpen?: boolean;
  /** 内嵌模式：去掉外层 Card，用细边框，便于放进另一张设置卡内部。 */
  bare?: boolean;
}) {
  const trigger = (
    <CollapsibleTrigger
      className={cn(
        "group flex w-full items-center gap-2 text-left",
        bare ? "border-border/60 rounded-md border px-2.5 py-2" : "px-(--card-spacing) py-2.5",
      )}
    >
      <span className="text-sm font-semibold">{title}</span>
      {hint && <span className="text-muted-foreground text-[12px]">{hint}</span>}
      <ChevronDownIcon className="text-muted-foreground ml-auto size-3.5 transition-transform group-data-[state=open]:rotate-180" />
      <span className="text-muted-foreground group-data-[state=open]:hidden text-[12px]">展开</span>
      <span className="text-muted-foreground hidden group-data-[state=open]:inline text-[12px]">收起</span>
    </CollapsibleTrigger>
  );
  const content = (
    <CollapsibleContent
      className={cn("border-border/60 border-t", bare ? "pt-2 pb-1" : "px-(--card-spacing) pt-2 pb-2")}
    >
      {children}
    </CollapsibleContent>
  );
  if (bare) {
    return (
      <Collapsible id={id} className={className} defaultOpen={defaultOpen}>
        {trigger}
        {content}
      </Collapsible>
    );
  }
  return (
    <Collapsible id={id} className={className} defaultOpen={defaultOpen}>
      <Card size="sm" className="gap-0 overflow-hidden">
        {trigger}
        {content}
      </Card>
    </Collapsible>
  );
}
