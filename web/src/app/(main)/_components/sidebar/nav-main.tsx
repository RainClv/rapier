"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { ChevronDown, ChevronRight } from "lucide-react";

import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { usePolling } from "@/hooks/use-polling";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import type {
  NavBadge,
  NavGroup,
  NavMainItem,
  NavMainLinkItem,
  NavMainParentItem,
} from "@/navigation/sidebar/sidebar-items";

import type { NavCounts } from "./use-nav-counts";

interface NavMainProps {
  readonly items: readonly NavGroup[];
  /** 由 AppSidebar 统一轮询后下发，NavMain 自己不再发请求。 */
  readonly counts: NavCounts;
}
interface NavItemProps {
  readonly item: NavMainItem;
  readonly isItemActive: (item: NavMainItem) => boolean;
  readonly isSubItemActive: (url: string) => boolean;
  readonly isSubmenuOpen: (item: NavMainParentItem) => boolean;
  readonly stat?: NavStat;
  readonly pending?: number;
  readonly onNavigate?: () => void;
}

interface NavGroupBlockProps {
  readonly group: NavGroup;
  readonly isItemActive: (item: NavMainItem) => boolean;
  readonly isSubItemActive: (url: string) => boolean;
  readonly isSubmenuOpen: (item: NavMainParentItem) => boolean;
  readonly statFor: (id: string) => NavStat | undefined;
  /** 待审审批数量；组收起时顶到组标题上当弱提示，展开后交给「审批中心」条目显示数字。 */
  readonly interceptPending: number;
  /** 移动端点了导航项后收起 Sheet。 */
  readonly onNavigate?: () => void;
}

/** 导航项右侧的数字角标；alert 时用警示色，表示「有待处理」而不是「总量」。 */
interface NavStat {
  readonly count: number;
  readonly alert?: boolean;
}

interface NavLinkItemProps {
  readonly item: NavMainLinkItem;
  readonly isActive: boolean;
  readonly showIconFallback: boolean;
  readonly stat?: NavStat;
  readonly pending?: number;
  readonly onNavigate?: () => void;
}

interface NavLinkIconProps {
  readonly item: NavMainLinkItem;
  readonly showFallback: boolean;
}

interface NavDropdownItemProps {
  readonly item: NavMainParentItem;
  readonly isActive: boolean;
  readonly isSubItemActive: (url: string) => boolean;
}

interface NavCollapsibleItemProps {
  readonly item: NavMainParentItem;
  readonly isActive: boolean;
  readonly defaultOpen: boolean;
  readonly isSubItemActive: (url: string) => boolean;
}

function CollapsedIconFallback({ title }: { title: string }) {
  return (
    <span className="flex size-4 shrink-0 items-center justify-center rounded-xs font-medium text-[12px] outline">
      {title.slice(0, 1)}
    </span>
  );
}

function hasSubItems(item: NavMainItem): item is NavMainParentItem {
  return Boolean(item.subItems?.length);
}

// 折叠组的展开态。只记「用户改过的组」，没记过的组仍走 sidebar-items 里的默认值，
// 这样以后调整默认收起/展开不会被历史 localStorage 顶掉。
const GROUP_STATE_KEY = "rapier:nav:groups";

function readGroupState(): Record<string, boolean> {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.localStorage.getItem(GROUP_STATE_KEY);
    return raw ? (JSON.parse(raw) as Record<string, boolean>) : {};
  } catch {
    return {};
  }
}

function writeGroupState(id: number, open: boolean) {
  try {
    const map = readGroupState();
    map[String(id)] = open;
    window.localStorage.setItem(GROUP_STATE_KEY, JSON.stringify(map));
  } catch {
    // 隐私模式下 localStorage 不可写，静默降级为「本次会话有效」
  }
}

export function NavMain({ items, counts }: NavMainProps) {
  const { setOpenMobile } = useSidebar();
  const rawPath = usePathname();
  // 路由段含中文，pathname 可能是百分号编码，解码后再与导航 url 比较，保证高亮命中。
  const path = (() => {
    try {
      return decodeURIComponent(rawPath);
    } catch {
      return rawPath;
    }
  })();

  // 高亮必须包含子路由：漏了前缀匹配时，进 /function/findings/detail 或
  // /system/agents/detail 会让侧栏父项整体失去高亮，用户不知道自己在哪。
  const matches = (url: string) => path === url || path.startsWith(`${url}/`);

  const isItemActive = (item: NavMainItem) => {
    if (hasSubItems(item)) {
      return item.subItems.some((sub) => matches(sub.url));
    }

    return matches(item.url);
  };

  const isSubItemActive = (url: string) => matches(url);

  const isSubmenuOpen = (item: NavMainParentItem) => {
    return item.subItems.some((sub) => matches(sub.url));
  };

  // 移动端侧栏是 Sheet：点完导航必须自己收起，否则每次都要再点一次遮罩。
  const closeOnMobile = React.useCallback(() => {
    setOpenMobile(false);
  }, [setOpenMobile]);

  // 待审审批全侧栏只轮询一次：组标题上的琥珀点与「审批记录」的数字共用这一份值，
  // 避免每个消费方各开一个 5s 定时器。
  const interceptPending = useInterceptPending();

  const statFor = (id: string) => {
    switch (id) {
      case "findings":
        // 只显示总数。真实库常年「全部待处理」，把 pending 染红等于常态告警，没有区分度；
        // 待办紧迫性由「审批记录」的 amber 角标单独承担。
        return { count: counts.findings };
      case "assets":
        return { count: counts.assets };
      case "tasks":
        return { count: counts.tasks };
      default:
        return undefined;
    }
  };

  return (
    <>
      {items.map((group) => (
        <NavGroupBlock
          key={group.id}
          group={group}
          isItemActive={isItemActive}
          isSubItemActive={isSubItemActive}
          isSubmenuOpen={isSubmenuOpen}
          statFor={statFor}
          interceptPending={interceptPending}
          onNavigate={closeOnMobile}
        />
      ))}
    </>
  );
}

/**
 * 一个导航分组。带 defaultOpen 的组可折叠，否则恒展开。
 * 折叠态写 localStorage：配置区默认收起，用户展开过一次就记住。
 */
function NavGroupBlock({
  group,
  isItemActive,
  isSubItemActive,
  isSubmenuOpen,
  statFor,
  interceptPending,
  onNavigate,
}: NavGroupBlockProps) {
  const { state, isMobile } = useSidebar();
  const collapsible = group.defaultOpen !== undefined;
  // 折叠成图标栏时强制展开，否则收起过的组会把图标一起藏掉。
  const forcedOpen = state === "collapsed" && !isMobile;

  const [open, setOpen] = React.useState(group.defaultOpen ?? true);

  // 当前页面落在这个组里时必须展开，否则用户进了 /system/llm 却看见「配置与集成」是收起的。
  // 只在 hasActive 变为 true 时强制展开；用户在当前组内手动收起仍然有效。
  const hasActive = group.items.some((item) => isItemActive(item));
  React.useEffect(() => {
    if (hasActive) setOpen(true);
  }, [hasActive]);

  React.useEffect(() => {
    if (!collapsible) return;
    const saved = readGroupState()[String(group.id)];
    if (typeof saved !== "boolean") return;
    // 恢复历史展开态，但当前页就在这个组里时不能被「上次收起」盖掉
    setOpen(hasActive ? true : saved);
    // 只在挂载时恢复一次，之后以交互为准
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hasActive, group.id, collapsible]);

  const handleOpenChange = (next: boolean) => {
    setOpen(next);
    writeGroupState(group.id, next);
  };

  const isOpen = forcedOpen ? true : open;
  // 组收起时，组内条目的角标全是不可见的——待审是有时效的，所以在标题上补一个琥珀点；
  // 组一展开就交给审批条目自己的数字，标题上的点同时消失，不重复出现。
  //
  // 审批已拆成独立一级路由 /system/approvals，id 由 "intercept" 改为 "approvals"。
  // 两个 id 都要认：历史 id 仍在别的分组配置里，只认一个就等于让琥珀点静默消失。
  const hasApprovalEntry = group.items.some((item) => item.id === "approvals" || item.id === "intercept");
  const showPendingOnLabel = collapsible && !isOpen && interceptPending > 0 && hasApprovalEntry;

  // 待审数字只挂一个条目：优先「审批中心」（独立一级路由），
  // 只有本组没有审批中心时才回落到「风控与规则」，避免同一份计数在两处同时亮起。
  const pendingEntryId = group.items.some((item) => item.id === "approvals") ? "approvals" : "intercept";

  return (
    <Collapsible
      open={isOpen}
      onOpenChange={forcedOpen ? undefined : handleOpenChange}
      className="group/navgroup"
      asChild
    >
      <SidebarGroup
        className={cn(
          // 五个分组同一套条目样式：字号 13px、字色与图标不透明度和主战场一致。
          // 分组只靠组标题（12px / 70% 字色）与组间距区分，不在条目上做「次级弱化」——
          // 主战场与运行／数据／配置／运维的条目此前差在 80% 字色 + 70% 图标透明度，
          // 视觉上像两套列表，用户明确要求统一。
          "[&_[data-sidebar=menu-button]]:text-[13px] [&_[data-sidebar=menu-sub-button]]:text-[13px]",
        )}
      >
        {group.label &&
          (collapsible ? (
            <CollapsibleTrigger asChild>
              <button
                type="button"
                data-slot="sidebar-group-label"
                data-sidebar="group-label"
                className="flex h-8 w-full shrink-0 cursor-pointer items-center gap-1 rounded-md px-2 font-medium text-sidebar-foreground/70 text-xs outline-hidden transition-colors hover:text-sidebar-foreground focus-visible:ring-2 focus-visible:ring-sidebar-ring group-data-[collapsible=icon]:hidden"
              >
                <span>{group.label}</span>
                <span className="ml-auto flex items-center gap-1.5">
                  {showPendingOnLabel ? <InterceptPendingDot /> : null}
                  <ChevronDown
                    className={cn("size-3.5 opacity-50 transition-transform duration-200", !isOpen && "-rotate-90")}
                  />
                </span>
              </button>
            </CollapsibleTrigger>
          ) : (
            <SidebarGroupLabel className="group-data-[collapsible=icon]:pointer-events-none">
              {group.label}
            </SidebarGroupLabel>
          ))}
        <CollapsibleContent>
          <SidebarGroupContent>
            <SidebarMenu>
              {group.items.map((item) => (
                <NavItem
                  key={item.id}
                  item={item}
                  isItemActive={isItemActive}
                  isSubItemActive={isSubItemActive}
                  isSubmenuOpen={isSubmenuOpen}
                  stat={statFor(item.id)}
                  pending={item.id === pendingEntryId ? interceptPending : undefined}
                  onNavigate={onNavigate}
                />
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </CollapsibleContent>
      </SidebarGroup>
    </Collapsible>
  );
}

function NavItem({ item, isItemActive, isSubItemActive, isSubmenuOpen, stat, pending, onNavigate }: NavItemProps) {
  const { state, isMobile } = useSidebar();
  const isCollapsedDesktop = state === "collapsed" && !isMobile;

  if (!hasSubItems(item)) {
    return (
      <NavLinkItem
        item={item}
        isActive={isItemActive(item)}
        showIconFallback={isCollapsedDesktop}
        stat={stat}
        pending={pending}
        onNavigate={onNavigate}
      />
    );
  }

  if (isCollapsedDesktop) {
    return <NavDropdownItem item={item} isActive={isItemActive(item)} isSubItemActive={isSubItemActive} />;
  }

  return (
    <NavCollapsibleItem
      item={item}
      isActive={isItemActive(item)}
      defaultOpen={isSubmenuOpen(item)}
      isSubItemActive={isSubItemActive}
    />
  );
}

/**
 * 待审审批的数量：每 5s 拉一次 /api/intercept/pending。
 * 全侧栏只在 NavMain 里调用一次，组标题的琥珀点与「审批中心」条目的数字共用这一份值。
 * 走 usePolling：后台标签页自动暂停，切回前台立刻补一次。
 */
function useInterceptPending(): number {
  const [count, setCount] = React.useState(0);

  const poll = React.useCallback(async () => {
    try {
      const list = await api.interceptPending();
      setCount(list.length);
    } catch {
      // 未登录 / 网络抖动：下次 tick 再取，不打扰；也不要把上一次的数字清零。
    }
  }, []);

  usePolling(() => void poll(), 5000);

  return count;
}

function pendingLabel(count: number) {
  return count > 99 ? "99+" : String(count);
}

/** 组收起时的弱提示：只一个琥珀点，不放数字（数字在展开后的「审批记录」上）。 */
function InterceptPendingDot() {
  return (
    <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-amber-500 shadow-[0_0_5px] shadow-amber-500/70" />
  );
}

/** 「审批记录」条目上的待审计数徽标。位置样式与其它计数角标一致（绝对定位到行尾）。 */
function InterceptPendingCount({ count }: { count: number }) {
  return (
    <SidebarMenuBadge className="flex h-4.5 min-w-[18px] items-center justify-center rounded-full bg-amber-500 px-1 font-semibold text-[12px] text-white leading-none shadow-sm ring-1 ring-amber-400/40">
      {pendingLabel(count)}
    </SidebarMenuBadge>
  );
}

function NavLinkItem({ item, isActive, showIconFallback, stat, pending, onNavigate }: NavLinkItemProps) {
  // 待审数字优先于普通总数：同一个位置不能显示两个数，而「有几条在等人批」比「总共有几条」更急。
  let badge: React.ReactNode = <NavItemBadge badge={item.badge} />;
  if (pending && pending > 0) {
    badge = <InterceptPendingCount count={pending} />;
  } else if (stat && stat.count > 0) {
    badge = <NavCountBadge stat={stat} />;
  }

  return (
    <SidebarMenuItem>
      <SidebarMenuButton asChild aria-disabled={item.disabled} tooltip={item.title} isActive={isActive}>
        <Link
          prefetch={false}
          href={item.url}
          target={item.newTab ? "_blank" : undefined}
          rel={item.newTab ? "noreferrer" : undefined}
          onClick={item.newTab ? undefined : onNavigate}
        >
          <NavLinkIcon item={item} showFallback={showIconFallback} />
          <span>{item.title}</span>
        </Link>
      </SidebarMenuButton>
      {badge}
    </SidebarMenuItem>
  );
}

function NavLinkIcon({ item, showFallback }: NavLinkIconProps) {
  const Icon = item.icon;

  if (Icon) {
    return <Icon />;
  }

  if (showFallback) {
    return <CollapsedIconFallback title={item.title} />;
  }

  return null;
}

function NavDropdownItem({ item, isActive, isSubItemActive }: NavDropdownItemProps) {
  const Icon = item.icon;

  return (
    <SidebarMenuItem>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <SidebarMenuButton tooltip={item.title} isActive={isActive} disabled={item.disabled}>
            {Icon ? <Icon /> : <CollapsedIconFallback title={item.title} />}
            <span>{item.title}</span>
          </SidebarMenuButton>
        </DropdownMenuTrigger>

        <DropdownMenuContent side="right" align="start" sideOffset={12} className="w-48">
          <DropdownMenuGroup>
            {item.subItems.map((subItem) => {
              const SubIcon = subItem.icon;

              return (
                <DropdownMenuItem key={subItem.id} asChild disabled={subItem.disabled}>
                  <Link
                    prefetch={false}
                    href={subItem.url}
                    target={subItem.newTab ? "_blank" : undefined}
                    rel={subItem.newTab ? "noreferrer" : undefined}
                    aria-current={isSubItemActive(subItem.url) ? "page" : undefined}
                    className="flex items-center gap-2"
                  >
                    {SubIcon && <SubIcon />}
                    <span>{subItem.title}</span>
                  </Link>
                </DropdownMenuItem>
              );
            })}
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
    </SidebarMenuItem>
  );
}

function NavCollapsibleItem({ item, isActive, defaultOpen, isSubItemActive }: NavCollapsibleItemProps) {
  const Icon = item.icon;

  return (
    <Collapsible asChild defaultOpen={defaultOpen} className="group/collapsible">
      <SidebarMenuItem>
        <CollapsibleTrigger asChild>
          <SidebarMenuButton tooltip={item.title} isActive={isActive} disabled={item.disabled}>
            {Icon && <Icon />}
            <span className="truncate">{item.title}</span>
            {/* 折叠箭头包一层 span 承接 ml-auto，标题才能稳定 truncate */}
            <span className="ml-auto flex items-center gap-1.5">
              <ChevronRight className="transition-transform duration-200 group-data-[state=open]/collapsible:rotate-90" />
            </span>
          </SidebarMenuButton>
        </CollapsibleTrigger>
        <NavItemBadge badge={item.badge} />

        <CollapsibleContent>
          <SidebarMenuSub>
            {item.subItems.map((subItem) => {
              const SubIcon = subItem.icon;

              return (
                <SidebarMenuSubItem key={subItem.id}>
                  <SidebarMenuSubButton
                    asChild
                    aria-disabled={subItem.disabled}
                    isActive={isSubItemActive(subItem.url)}
                  >
                    <Link
                      prefetch={false}
                      href={subItem.url}
                      target={subItem.newTab ? "_blank" : undefined}
                      rel={subItem.newTab ? "noreferrer" : undefined}
                    >
                      {SubIcon && <SubIcon />}
                      <span>{subItem.title}</span>
                    </Link>
                  </SidebarMenuSubButton>
                </SidebarMenuSubItem>
              );
            })}
          </SidebarMenuSub>
        </CollapsibleContent>
      </SidebarMenuItem>
    </Collapsible>
  );
}

function NavCountBadge({ stat }: { stat: NavStat }) {
  return (
    <SidebarMenuBadge
      className={cn(
        "font-medium text-[12px] tabular-nums group-data-[collapsible=icon]:hidden",
        stat.alert ? "text-destructive" : "text-sidebar-foreground/55",
      )}
    >
      {stat.count > 999 ? "999+" : stat.count}
    </SidebarMenuBadge>
  );
}

function NavItemBadge({ badge }: { badge?: NavBadge }) {
  if (!badge) {
    return null;
  }

  return (
    <SidebarMenuBadge
      className={cn(
        "rounded-sm border capitalize",
        badge === "new" &&
          "border-green-600 text-tone-green peer-hover/menu-button:text-tone-green peer-data-active/menu-button:text-tone-green",
        badge === "soon" && "border-muted-foreground text-muted-foreground",
      )}
    >
      {badge}
    </SidebarMenuBadge>
  );
}
