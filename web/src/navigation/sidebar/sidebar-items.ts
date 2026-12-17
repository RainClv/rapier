import {
  ArrowLeftRight,
  BellRing,
  BookOpen,
  Bot,
  Boxes,
  Brain,
  Bug,
  Database,
  Layers3,
  LayoutGrid,
  ListChecks,
  type LucideIcon,
  MessagesSquare,
  Plug,
  RadioTower,
  ScrollText,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

/**
 * 分组只承担「标题 + 间距」的作用，条目样式全侧栏一致（13px、字色与图标同不透明度）。
 * 不再有 primary / secondary 层级：曾经用 80% 字色 + 70% 图标透明度弱化次级组，
 * 结果各组看起来像两套列表，已按用户要求统一。
 */

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  /**
   * 折叠组的默认展开态。不填 = 不可折叠，恒展开（指挥 / 目标与证据）。
   * 能力装配、风控与运维属于低频配置区，默认收起。
   */
  defaultOpen?: boolean;
  items: NavMainItem[];
}

/**
 * 导航按「作战闭环」分组，而不是按页面数量分组（设计口径见
 * design/ui-redesign/blueprint/DESIGN-SPEC.md §3）：
 *
 * - 指挥 / 目标与证据：每天都要进的高频区，恒展开。
 * - 能力装配 / 风控与运维：低频配置区，可折叠并记忆展开态。
 *
 * 顶层从 18 项收敛到 15 项：模型与 Agent、工具链、知识三组合并为子菜单，
 * 不是为了藏功能，而是让第一屏全部是「作战」动作。
 *
 * 审批独立成一级路由 /system/approvals：审批是高频、有时效压力的动作，
 * 原先和自治档位 / 规则版本 / 治理链一起挤在 8 页签的拦截规则页里，
 * 用户要穿过 7 个低频页签才能回到待办——这是上一版最大的信息架构错配。
 *
 * 历史路由全部保留：/system/intercept 继续存在（旧 approvals / governance /
 * intercept-assets 锚点与跳转都还在），只是不再是审批的唯一入口。
 */
export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "指挥",
    items: [
      { id: "dashboard", title: "总览", url: "/dashboard", icon: LayoutGrid },
      { id: "tasks", title: "任务", url: "/function/tasks", icon: ListChecks },
      { id: "chat", title: "对话", url: "/chat", icon: MessagesSquare },
      { id: "c2", title: "C2 控制", url: "/function/c2", icon: RadioTower },
    ],
  },
  {
    id: 2,
    label: "目标与证据",
    items: [
      { id: "assets", title: "资产", url: "/function/assets", icon: Boxes },
      { id: "findings", title: "漏洞", url: "/function/findings", icon: Bug },
      { id: "traffic", title: "流量", url: "/function/traffic", icon: ArrowLeftRight },
    ],
  },
  {
    id: 4,
    label: "能力装配",
    defaultOpen: false,
    items: [
      {
        id: "models",
        title: "模型与 Agent",
        icon: Brain,
        subItems: [
          { id: "llm", title: "LLM 配置", url: "/system/llm", icon: Brain },
          { id: "agents", title: "Agent", url: "/system/agents", icon: Bot },
        ],
      },
      {
        id: "toolchain",
        title: "工具链",
        icon: Wrench,
        subItems: [
          { id: "tools", title: "工具", url: "/system/tools", icon: Wrench },
          { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
          { id: "skills", title: "技能", url: "/skills", icon: Layers3 },
        ],
      },
      {
        id: "knowledge",
        title: "知识与情报",
        icon: BookOpen,
        subItems: [
          { id: "kb", title: "知识库", url: "/knowledge", icon: BookOpen },
          { id: "intel", title: "漏洞情报", url: "/function/intel", icon: Database },
        ],
      },
    ],
  },
  {
    id: 5,
    label: "风控与运维",
    defaultOpen: false,
    items: [
      { id: "approvals", title: "审批中心", url: "/system/approvals", icon: ShieldCheck },
      { id: "intercept", title: "风控与规则", url: "/system/intercept", icon: ShieldAlert },
      { id: "notify", title: "通知推送", url: "/system/notify", icon: BellRing },
      { id: "logs", title: "系统日志", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: Settings2 },
    ],
  },
];
