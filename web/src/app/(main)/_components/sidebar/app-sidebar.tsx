"use client";

import Link from "next/link";

import { PanelLeftClose, PanelLeftOpen } from "lucide-react";

import { RapierLogo } from "@/components/rapier-logo";
import { Button } from "@/components/ui/button";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { useCurrentUser } from "@/hooks/use-current-user";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

import { NavMain } from "./nav-main";
import { NavTaskContext } from "./nav-task-context";
import { NavUser } from "./nav-user";
import { useNavCounts } from "./use-nav-counts";
import { WorkspaceSwitcher } from "./workspace-switcher";

/**
 * 侧栏折叠开关。
 *
 * 原先在顶栏左侧（`SidebarTrigger`），顶栏整条撤掉后移到这里——品牌行右端。
 * 不在 SidebarTrigger 上改图标，是因为它写死 `PanelLeftIcon`：展开态需要
 * 「收起」语义（PanelLeftClose），折叠态需要「展开」语义（PanelLeftOpen），
 * 两态同图标会让人在 48px 宽的图标栏里猜这个按钮干什么。
 * 仍保留 `data-slot="sidebar-trigger"`，与 shadcn 的钩子保持一致。
 */
function SidebarCollapseButton() {
  const { state, toggleSidebar } = useSidebar();
  const collapsed = state === "collapsed";
  const label = collapsed ? "展开侧栏" : "收起侧栏";

  return (
    <Button
      aria-label={label}
      className="text-sidebar-foreground/55 hover:bg-sidebar-accent hover:text-sidebar-foreground shrink-0"
      data-sidebar="trigger"
      data-slot="sidebar-trigger"
      onClick={toggleSidebar}
      size="icon-sm"
      title={label}
      variant="ghost"
    >
      {collapsed ? <PanelLeftOpen /> : <PanelLeftClose />}
    </Button>
  );
}

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const currentUser = useCurrentUser();

  // 角标与任务上下文卡共用一次轮询，避免两个组件各打一遍 /api/tasks。
  const counts = useNavCounts();

  return (
    <Sidebar {...props}>
      <SidebarHeader>
        {/* 品牌行：展开态「logo + 名称」占满，折叠开关贴右；折叠态（3rem）
            放不下品牌，只留居中开关——48px 宽的栏里塞 40px logo 再塞按钮必然溢出。 */}
        <div className="flex items-center gap-1 group-data-[collapsible=icon]:justify-center">
          <SidebarMenu className="min-w-0 flex-1 group-data-[collapsible=icon]:hidden">
            <SidebarMenuItem>
              <SidebarMenuButton asChild>
                {/* 品牌点击统一落到总览：此前跳任务页，而导航第一项是总览，
                    「工作台首页」和「总览」在心智上是分裂的。 */}
                <Link prefetch={false} href="/dashboard">
                  {/* logo 底色用半透明黑：亮色主题下形成足够深的承托，暗色主题下与侧栏自然融合。
                      brand-logo 承托块内的 svg 走专属高对比描边，避免被 SidebarMenuButton 的
                      [&_svg]:size-4 压成 16px、也避免亮色主题下描边色随主题变量变浅。 */}
                  <span className="brand-logo flex size-8 shrink-0 items-center justify-center rounded-[9px] bg-black/70 ring-1 ring-white/15">
                    <RapierLogo variant="mark" size={22} tone="onDark" label="RAPIER" />
                  </span>
                  <span className="rapier-word text-base font-semibold">RAPIER</span>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
          </SidebarMenu>
          <SidebarCollapseButton />
        </div>
        {/* 工作台切换器：常驻，取代藏在头像菜单里的切换入口 */}
        <div className="group-data-[collapsible=icon]:hidden">
          <WorkspaceSwitcher current="pentest" />
        </div>
        <NavTaskContext task={counts.activeTask} />
      </SidebarHeader>
      <SidebarContent>
        <NavMain items={sidebarItems} counts={counts} />
        {/* <NavDocuments items={data.documents} /> */}
        {/* <NavSecondary items={data.navSecondary} className="mt-auto" /> */}
      </SidebarContent>
      <SidebarFooter>
        <NavUser user={currentUser} />
      </SidebarFooter>
    </Sidebar>
  );
}
