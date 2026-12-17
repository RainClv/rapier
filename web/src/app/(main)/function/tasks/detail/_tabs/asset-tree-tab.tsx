"use client";

import * as React from "react";

import {
  AppWindow,
  Building2,
  ChevronRightIcon,
  CircleDashedIcon,
  Globe,
  Link2,
  type LucideIcon,
  Radio,
  RefreshCw,
  Server,
  Waypoints,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { AssetTreeNode } from "@/lib/types";
import { cn } from "@/lib/utils";

type Kind = AssetTreeNode["kind"];
type SnapshotState = NonNullable<AssetTreeNode["snapshot_state"]>;

type KindMeta = { label: string; icon: LucideIcon; iconBg: string };

// 图标与配色沿用平台一致的 kind 配色，语义与全局资产视图保持统一。
const kindMeta: Record<Kind, KindMeta> = {
  company: { label: "公司", icon: Building2, iconBg: "bg-slate-500" },
  root_domain: { label: "根域名", icon: Globe, iconBg: "bg-indigo-500" },
  subdomain: { label: "子域名", icon: Waypoints, iconBg: "bg-blue-500" },
  ip: { label: "IP", icon: Server, iconBg: "bg-cyan-600" },
  service: { label: "服务", icon: Radio, iconBg: "bg-amber-500" },
  app: { label: "App", icon: AppWindow, iconBg: "bg-fuchsia-500" },
  endpoint: { label: "端点", icon: Link2, iconBg: "bg-rose-500" },
  none: { label: "未关联", icon: CircleDashedIcon, iconBg: "bg-slate-500" },
};

const SNAPSHOT_META: Record<SnapshotState, { label: string; cls: string }> = {
  NEW: { label: "新增", cls: "border-cyan-500/60 text-tone-cyan" },
  CHANGED: { label: "变更", cls: "border-amber-500/60 text-tone-amber" },
  STALE: { label: "过期", cls: "border-red-500/60 text-tone-red" },
  UNCHANGED: { label: "继承", cls: "border-slate-500/50 text-tone-slate" },
  NONE: { label: "无快照", cls: "border-slate-400/50 text-tone-slate" },
};

interface TreeNode extends AssetTreeNode {
  children: TreeNode[];
  depth: number;
}

function buildTree(nodes: AssetTreeNode[]): TreeNode[] {
  const byKey = new Map<string, TreeNode>();
  for (const node of nodes) {
    byKey.set(node.key, { ...node, children: [], depth: 0 });
  }
  const roots: TreeNode[] = [];
  for (const node of nodes) {
    const current = byKey.get(node.key);
    if (!current) continue;
    const parent = node.parent ? byKey.get(node.parent) : undefined;
    // 父节点缺失（数据被裁剪/孤儿节点）时上提为顶层，不让整棵子树消失。
    if (parent) parent.children.push(current);
    else roots.push(current);
  }
  const setDepth = (node: TreeNode, depth: number) => {
    node.depth = depth;
    for (const child of node.children) setDepth(child, depth + 1);
  };
  for (const root of roots) setDepth(root, 0);
  return roots;
}

function AssetTreeRow({ node, open, onToggle }: { node: TreeNode; open: boolean; onToggle: () => void }) {
  const meta = kindMeta[node.kind] ?? kindMeta.none;
  const Icon = meta.icon;
  const hasChildren = node.children.length > 0;
  const snapshot = node.snapshot_state ? SNAPSHOT_META[node.snapshot_state] : undefined;
  // UNCHANGED 枝：snapshot_note 为空时补一句"继承复用"默认说明，让复用一眼可见。
  const rowTitle =
    node.snapshot_note ||
    (node.snapshot_state === "UNCHANGED"
      ? `继承自上轮快照，本轮未重复测试 · 上轮发现 ${node.finding_count} 个`
      : node.label);

  return (
    <div
      className={cn("group flex items-center gap-1.5 rounded-md pr-2 text-sm", !node.in_scope && "opacity-55")}
      style={{ paddingLeft: `${node.depth * 16}px` }}
      title={rowTitle}
    >
      {hasChildren ? (
        <button
          type="button"
          onClick={onToggle}
          className="text-muted-foreground hover:text-foreground flex size-5 shrink-0 items-center justify-center rounded"
          aria-label={open ? "折叠" : "展开"}
          aria-expanded={open}
        >
          <ChevronRightIcon className={cn("size-3.5 transition-transform", open && "rotate-90")} />
        </button>
      ) : (
        <span className="size-5 shrink-0" />
      )}
      <span className={cn("flex size-5 shrink-0 items-center justify-center rounded", meta.iconBg)}>
        <Icon className="size-3 text-white" />
      </span>
      <span
        className={cn("min-w-0 flex-1 truncate font-mono text-xs", node.tested && node.in_scope && "text-tone-green")}
        title={node.label}
      >
        {node.label}
      </span>
      {node.tested && node.in_scope && (
        <span className="size-1.5 shrink-0 rounded-full bg-emerald-500" title="已测试" />
      )}
      {node.finding_count > 0 && (
        <Badge variant="outline" className="shrink-0 px-1.5 text-[12px] tabular-nums" title="发现数">
          <span className="text-muted-foreground">发现</span> {node.finding_count}
        </Badge>
      )}
      {snapshot && node.snapshot_state !== "NONE" && (
        <Badge variant="outline" className={cn("shrink-0 px-1.5 text-[12px]", snapshot.cls)}>
          {snapshot.label}
        </Badge>
      )}
    </div>
  );
}

export function AssetTreeTab({ taskId }: { taskId: string }) {
  const [nodes, setNodes] = React.useState<AssetTreeNode[]>([]);
  const [expanded, setExpanded] = React.useState<Set<string>>(() => new Set());
  const [loading, setLoading] = React.useState(true);
  const initializedRef = React.useRef(false);

  const fetchTree = React.useCallback(() => {
    setLoading(true);
    api
      .taskAssetTree(taskId)
      .then((data) => {
        const list = data ?? [];
        setNodes(list);
        // 首次载入：默认展开前两层（根节点 + 其直接子节点），深层折叠。
        // 之后轮询不覆盖用户手动展开/折叠的状态。
        if (!initializedRef.current) {
          initializedRef.current = true;
          const byKey = new Map(list.map((n) => [n.key, n]));
          const roots = list.filter((n) => !n.parent || !byKey.has(n.parent));
          const initial = new Set<string>();
          for (const root of roots) {
            initial.add(root.key);
            for (const child of list) {
              if (child.parent === root.key) initial.add(child.key);
            }
          }
          setExpanded(initial);
        }
      })
      .catch(() => {
        /* 保留上一次数据 */
      })
      .finally(() => setLoading(false));
  }, [taskId]);

  React.useEffect(() => {
    initializedRef.current = false;
    fetchTree();
    const timer = setInterval(() => {
      if (!document.hidden) void fetchTree();
    }, 10_000);
    return () => clearInterval(timer);
  }, [fetchTree]);

  const roots = React.useMemo(() => buildTree(nodes), [nodes]);
  const total = nodes.length;
  const inScope = nodes.filter((n) => n.in_scope).length;
  const newCount = nodes.filter((n) => n.snapshot_state === "NEW").length;
  const changedCount = nodes.filter((n) => n.snapshot_state === "CHANGED").length;
  const inheritedCount = nodes.filter((n) => n.snapshot_state === "UNCHANGED").length;

  const toggle = React.useCallback((key: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  const rows: React.ReactNode[] = [];
  const pushRows = (list: TreeNode[]) => {
    for (const node of list) {
      const open = expanded.has(node.key);
      rows.push(<AssetTreeRow key={node.key} node={node} open={open} onToggle={() => toggle(node.key)} />);
      if (open && node.children.length > 0) pushRows(node.children);
    }
  };
  pushRows(roots);

  return (
    <Card className="flex min-h-0 flex-1 flex-col py-0">
      <CardContent className="flex min-h-0 flex-1 flex-col gap-3 p-3">
        {/* 图例 + 统计 + 刷新（叠加卡片风格，沿用平台一致风格） */}
        <div className="bg-card/95 flex flex-col gap-2.5 rounded-lg border p-3 text-xs">
          <div className="flex items-center justify-between gap-3">
            {total > 0 ? (
              <span className="text-muted-foreground">
                节点 <span className="text-foreground font-semibold tabular-nums">{total}</span> · 范围内{" "}
                <span className="text-foreground font-semibold tabular-nums">{inScope}</span> · 新增{" "}
                <span className="text-tone-cyan font-semibold tabular-nums">{newCount}</span> · 变更{" "}
                <span className="text-tone-amber font-semibold tabular-nums">{changedCount}</span> · 继承{" "}
                <span className="text-tone-slate font-semibold tabular-nums">{inheritedCount}</span>
              </span>
            ) : (
              <span className="text-muted-foreground">{loading ? "加载中…" : "暂无资产树（先从入口点探测资产）"}</span>
            )}
            <Button
              variant="ghost"
              size="icon"
              className="size-6 shrink-0"
              onClick={fetchTree}
              disabled={loading}
              title="刷新"
              aria-label="刷新资产树"
            >
              <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
            </Button>
          </div>
          <div className="flex flex-wrap gap-x-3 gap-y-1.5">
            {(Object.keys(kindMeta) as Kind[]).map((kind) => {
              const meta = kindMeta[kind];
              const Icon = meta.icon;
              return (
                <span key={kind} className="inline-flex items-center gap-1.5">
                  <span className={cn("flex size-4 items-center justify-center rounded", meta.iconBg)}>
                    <Icon className="size-2.5 text-white" />
                  </span>
                  {meta.label}
                </span>
              );
            })}
          </div>
          <div className="border-border/60 text-muted-foreground flex flex-wrap gap-x-3 gap-y-1.5 border-t pt-2">
            <span className="inline-flex items-center gap-1.5">
              <span className="size-1.5 rounded-full bg-emerald-500" /> 已测试
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-3 rounded-full bg-neutral-300 opacity-55" /> 范围外
            </span>
            {(Object.keys(SNAPSHOT_META) as SnapshotState[])
              .filter((state) => state !== "NONE")
              .map((state) => (
                <span key={state} className="inline-flex items-center gap-1.5">
                  <Badge variant="outline" className={cn("px-1.5 text-[12px]", SNAPSHOT_META[state].cls)}>
                    {SNAPSHOT_META[state].label}
                  </Badge>
                </span>
              ))}
          </div>
        </div>

        {/* 树主体 */}
        <div className="min-h-0 flex-1 scrollbar-thin scrollbar-track-transparent overflow-auto">
          {loading && total === 0 ? (
            <div className="flex justify-center py-14">
              <Spinner />
            </div>
          ) : rows.length === 0 ? (
            <p className="text-muted-foreground py-14 text-center text-sm">暂无资产树（先从入口点探测资产）</p>
          ) : (
            <div className="flex flex-col gap-0.5">{rows}</div>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
