"use client";

import * as React from "react";

import {
  BuildingIcon,
  ChevronRightIcon,
  CircleDashedIcon,
  GitBranchIcon,
  GlobeIcon,
  LinkIcon,
  type LucideIcon,
  NetworkIcon,
  RefreshCwIcon,
  SearchIcon,
  ServerIcon,
  SmartphoneIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import type { FindingAssetKind, FindingAssetNode } from "@/lib/types";
import { cn } from "@/lib/utils";

// 图标沿用资产页的类型映射,同一种资产在两处长得一样。subdomain 单独换成
// GitBranch,这样根域与子域在树里一眼能分开。
const KIND_ICON: Record<FindingAssetKind, LucideIcon> = {
  company: BuildingIcon,
  root_domain: GlobeIcon,
  subdomain: GitBranchIcon,
  ip: NetworkIcon,
  app: SmartphoneIcon,
  service: ServerIcon,
  endpoint: LinkIcon,
  none: CircleDashedIcon,
};

// 每类资产一个语义色:扫一眼就能分辨企业 / 域名 / IP / 应用 / 接口的层级。
// 全部走主题 tone 变量,亮色与暗色主题下都能保持对比。
const KIND_TONE: Record<FindingAssetKind, string> = {
  company: "text-tone-blue",
  root_domain: "text-tone-cyan",
  subdomain: "text-tone-cyan/70",
  ip: "text-violet-500 dark:text-violet-400",
  app: "text-tone-green",
  service: "text-tone-amber",
  endpoint: "text-tone-amber/80",
  none: "text-muted-foreground",
};

const KIND_LABEL: Record<FindingAssetKind, string> = {
  company: "企业",
  root_domain: "根域名",
  subdomain: "子域名",
  ip: "IP",
  app: "应用",
  service: "服务",
  endpoint: "接口",
  none: "未关联",
};

// TreeNode 是节点数组组装出来的树。后端已按「同父下发现多的在前」排好序,
// 这里只需按数组顺序挂载。
interface TreeNode extends FindingAssetNode {
  children: TreeNode[];
  depth: number;
  /** 树上真正渲染的文字;完整 label 仍保留在 label 里(悬停提示与面包屑用)。 */
  display: string;
}

// 搜索时把 display 里命中的片段标出来,用户能看出这行为什么留在结果里。
function Highlight({ text, keyword }: { text: string; keyword: string }) {
  const kw = keyword.trim();
  if (!kw) return <>{text}</>;
  const haystack = text.toLowerCase();
  const needle = kw.toLowerCase();
  const parts: React.ReactNode[] = [];
  let from = 0;
  let idx = haystack.indexOf(needle, from);
  while (idx !== -1) {
    if (idx > from) parts.push(text.slice(from, idx));
    parts.push(
      <mark key={idx} className="rounded-sm bg-amber-400/35 text-inherit">
        {text.slice(idx, idx + kw.length)}
      </mark>,
    );
    from = idx + kw.length;
    idx = haystack.indexOf(needle, from);
  }
  if (from < text.length) parts.push(text.slice(from));
  return <>{parts}</>;
}

function stripBrackets(host: string) {
  return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
}

function parseAssetURL(raw: string): URL | null {
  try {
    return new URL(raw);
  } catch {
    return null;
  }
}

// hostOf 取一个节点代表的宿主:URL 取 hostname,「host:port」取 host,其余就是
// 标签本身(根域名 / 子域名 / IP)。
function hostOf(label: string): string {
  const url = parseAssetURL(label);
  if (url) return stripBrackets(url.hostname);
  const hostPort = label.match(/^(.+):(\d+)$/);
  return stripBrackets(hostPort ? hostPort[1] : label);
}

// shortLabel 去掉与父节点重复的前缀。service / endpoint 的 label 是完整 URL,而
// 宿主域名/IP 上一行已经写过了 —— 深层节点本来就窄,再把 host 重复一遍,真正有
// 信息量的端口和路径就全被截断掉了。完整值仍在 title 与面包屑里。
function shortLabel(node: FindingAssetNode, parent?: FindingAssetNode): string {
  if (!parent) return node.label;

  // 子域名挂在根域名下:去掉根域名后缀,只留自己那一段。
  if (node.kind === "subdomain" && node.label.endsWith(`.${parent.label}`)) {
    return node.label.slice(0, -(parent.label.length + 1)) || node.label;
  }
  if (node.kind !== "service" && node.kind !== "endpoint") return node.label;

  // 父标签正好是自己的前缀(接口挂在同 URL 的服务下、服务挂在同 IP 下):直接砍掉。
  if (node.label.startsWith(parent.label)) {
    return node.label.slice(parent.label.length) || node.label;
  }

  // 否则只有父节点确实就是这个 URL 的宿主时才简写,不然会丢掉辨识信息
  // (比如服务因为缺子域名资产行而直接挂在根域名下,那就得显示完整 URL)。
  if (hostOf(node.label) !== hostOf(parent.label)) return node.label;

  const url = parseAssetURL(node.label);
  if (!url) return node.label;
  if (node.kind === "endpoint") return `${url.pathname}${url.search}` || "/";
  const scheme = url.protocol.replace(":", "");
  const port = url.port || (url.protocol === "https:" ? "443" : "80");
  return `${scheme} :${port}`;
}

export function buildAssetTree(nodes: FindingAssetNode[]): TreeNode[] {
  const byKey = new Map<string, TreeNode>();
  for (const node of nodes) {
    byKey.set(node.key, { ...node, children: [], depth: 0, display: node.label });
  }
  const roots: TreeNode[] = [];
  for (const node of nodes) {
    const current = byKey.get(node.key);
    if (!current) continue;
    const parent = node.parent ? byKey.get(node.parent) : undefined;
    // 父节点缺失(被截断层级丢掉)时上提为顶层,不让子树整个消失。
    if (parent) {
      parent.children.push(current);
      current.display = shortLabel(node, parent);
    } else {
      roots.push(current);
    }
  }
  const setDepth = (node: TreeNode, depth: number) => {
    node.depth = depth;
    for (const child of node.children) setDepth(child, depth + 1);
  };
  for (const root of roots) setDepth(root, 0);
  return roots;
}

// assetPathOf 返回从顶层到该节点的路径,用于右侧面包屑。每一级同样只显示相对
// 上一级的增量(display),完整值留在 label 里。
export function assetPathOf(nodes: FindingAssetNode[], key: string | null): (FindingAssetNode & { display: string })[] {
  if (!key) return [];
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const path: FindingAssetNode[] = [];
  const seen = new Set<string>();
  let current = byKey.get(key);
  while (current && !seen.has(current.key)) {
    seen.add(current.key);
    path.unshift(current);
    current = current.parent ? byKey.get(current.parent) : undefined;
  }
  return path.map((node, index) => ({ ...node, display: shortLabel(node, path[index - 1]) }));
}

// filterTree 按关键词过滤:命中的节点保留,并保留其整条祖先链(祖先自身可以不命中)。
// 命中节点的子孙一并保留,便于继续下钻。
function filterTree(nodes: TreeNode[], keyword: string): TreeNode[] {
  const kw = keyword.trim().toLowerCase();
  if (!kw) return nodes;
  const walk = (node: TreeNode): TreeNode | null => {
    const hit = node.label.toLowerCase().includes(kw);
    if (hit) return node;
    const children = node.children.map(walk).filter((c): c is TreeNode => c !== null);
    if (children.length === 0) return null;
    return { ...node, children };
  };
  return nodes.map(walk).filter((n): n is TreeNode => n !== null);
}

// collectKeys 收集一棵(子)树里的全部 key,用于「展开全部匹配项」。
function collectKeys(nodes: TreeNode[], out: Set<string> = new Set()): Set<string> {
  for (const node of nodes) {
    out.add(node.key);
    collectKeys(node.children, out);
  }
  return out;
}

interface AssetTreeProps {
  nodes: FindingAssetNode[];
  selected: string | null;
  onSelect: (key: string | null) => void;
  loading?: boolean;
  truncated?: boolean;
  droppedKinds?: string[];
  /** 未选中任何资产时右侧展示的发现总数,用于「全部资产」那一行。 */
  findingTotal: number;
  /** 资产视图不轮询,树的计数靠这个按钮或页面内的增删改来刷新。 */
  onRefresh?: () => void;
}

export function AssetTree({
  nodes,
  selected,
  onSelect,
  loading,
  truncated,
  droppedKinds,
  findingTotal,
  onRefresh,
}: AssetTreeProps) {
  const [keyword, setKeyword] = React.useState("");
  const [expanded, setExpanded] = React.useState<Set<string>>(() => new Set());
  // 记住用户手动折叠过的节点,免得「默认展开顶层」在每次刷新后又把它们撑开。
  const [collapsed, setCollapsed] = React.useState<Set<string>>(() => new Set());

  const roots = React.useMemo(() => buildAssetTree(nodes), [nodes]);
  const visible = React.useMemo(() => filterTree(roots, keyword), [roots, keyword]);

  // 搜索时把匹配到的分支全部展开,否则命中项藏在折叠节点里等于没搜。
  const searching = keyword.trim() !== "";
  const searchKeys = React.useMemo(() => (searching ? collectKeys(visible) : null), [searching, visible]);

  const isExpanded = React.useCallback(
    (node: TreeNode) => {
      if (searchKeys) return searchKeys.has(node.key);
      if (expanded.has(node.key)) return true;
      // 顶层默认展开一层:再深的层级要用户自己点开,免得一次铺开上千行。
      return node.depth === 0 && !collapsed.has(node.key);
    },
    [collapsed, expanded, searchKeys],
  );

  const toggle = React.useCallback(
    (node: TreeNode) => {
      const open = isExpanded(node);
      setExpanded((prev) => {
        const next = new Set(prev);
        if (open) next.delete(node.key);
        else next.add(node.key);
        return next;
      });
      setCollapsed((prev) => {
        const next = new Set(prev);
        if (open) next.add(node.key);
        else next.delete(node.key);
        return next;
      });
    },
    [isExpanded],
  );

  let emptyHint = "当前筛选下没有关联到资产的漏洞。";
  if (loading) emptyHint = "加载中…";
  else if (searching) emptyHint = "没有匹配的资产。";

  const rows: React.ReactNode[] = [];
  // guides 记录每一层祖先在其兄弟中是否还有后续项:true 时该列竖线要贯穿到
  // 下面所有子孙行,false 则留空。key 用祖先节点自己的 key,稳定且唯一。
  // 当前节点自身的 hasMore 决定折线是 ├ 还是 └。
  const pushRows = (list: TreeNode[], guides: { key: string; show: boolean }[] = []) => {
    for (let i = 0; i < list.length; i++) {
      const node = list[i];
      const open = isExpanded(node);
      const hasMore = i < list.length - 1;
      rows.push(
        <AssetTreeRow
          key={node.key}
          node={node}
          open={open}
          selected={selected === node.key}
          guides={guides}
          isLast={!hasMore}
          keyword={keyword}
          onToggle={() => toggle(node)}
          onSelect={() => onSelect(selected === node.key ? null : node.key)}
        />,
      );
      if (open && node.children.length > 0) pushRows(node.children, [...guides, { key: node.key, show: hasMore }]);
    }
  };
  pushRows(visible);

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2">
      <div className="flex items-center gap-1">
        <InputGroup className="flex-1">
          <InputGroupInput
            type="search"
            value={keyword}
            onChange={(event) => setKeyword(event.target.value)}
            placeholder="过滤资产"
            aria-label="过滤资产"
          />
          <InputGroupAddon>
            <SearchIcon aria-hidden="true" />
          </InputGroupAddon>
        </InputGroup>
        {onRefresh && (
          <Button
            size="icon"
            variant="ghost"
            className="size-8 shrink-0 text-muted-foreground"
            onClick={onRefresh}
            disabled={loading}
            aria-label="刷新资产树"
            title="刷新资产树"
          >
            <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} />
          </Button>
        )}
      </div>

      <button
        type="button"
        onClick={() => onSelect(null)}
        className={cn(
          "relative flex items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left text-sm",
          selected === null ? "bg-accent font-medium text-accent-foreground" : "hover:bg-accent/50",
          "after:absolute after:inset-y-1 after:left-0 after:w-0.5 after:rounded-full",
          selected === null ? "after:bg-primary" : "after:bg-transparent",
        )}
      >
        <span>全部资产</span>
        <span className="text-xs tabular-nums text-muted-foreground">{findingTotal}</span>
      </button>

      <div className="max-h-[24rem] min-h-0 flex-1 overflow-y-auto pr-2 lg:max-h-none">
        <div className="flex flex-col">
          {rows}
          {rows.length === 0 && <p className="px-2 py-8 text-center text-xs text-muted-foreground">{emptyHint}</p>}
        </div>
      </div>

      {truncated && (
        <p className="px-1 text-xs text-muted-foreground">
          资产过多，已隐藏{(droppedKinds ?? []).map((k) => KIND_LABEL[k as FindingAssetKind] ?? k).join(" / ")}
          层级（计数仍已计入上层）。用筛选或过滤框收窄可看到完整层级。
        </p>
      )}
    </div>
  );
}

function AssetTreeRow({
  node,
  open,
  selected,
  guides,
  isLast,
  keyword,
  onToggle,
  onSelect,
}: {
  node: TreeNode;
  open: boolean;
  selected: boolean;
  guides: { key: string; show: boolean }[];
  isLast: boolean;
  keyword: string;
  onToggle: () => void;
  onSelect: () => void;
}) {
  const Icon = KIND_ICON[node.kind] ?? GlobeIcon;
  const hasChildren = node.children.length > 0;
  const indent = 16; // 每层缩进,比原来的 10px 更松,层级拉开
  return (
    <div
      className={cn(
        "group relative flex items-center rounded-md pr-1 text-sm",
        selected ? "bg-accent text-accent-foreground" : "hover:bg-accent/50",
        // 选中态左侧锚点:长列表里一眼定位当前节点
        "after:pointer-events-none after:absolute after:inset-y-1 after:left-0 after:w-0.5 after:rounded-full",
        selected ? "after:bg-primary" : "after:bg-transparent group-hover:after:bg-border",
      )}
    >
      {/* 祖先导轨:每一列若祖先还有后续兄弟就贯穿竖线 */}
      {guides.map((guide, i) => (
        <span
          key={guide.key}
          aria-hidden="true"
          className={cn(
            "relative shrink-0 self-stretch",
            guide.show ? "border-l border-border/70" : "border-l border-transparent",
          )}
          style={{ width: `${indent}px`, marginLeft: i === 0 ? `${indent - 8}px` : 0 }}
        />
      ))}
      {/* 当前节点的折线:├ 竖线贯穿 / └ 只画上半截,再接一小段横线到图标 */}
      <span
        aria-hidden="true"
        className={cn("relative shrink-0 self-stretch", !isLast && "border-l border-border/70")}
        style={{ width: `${indent}px` }}
      >
        {isLast && <span className="absolute left-0 top-0 h-1/2 border-l border-border/70" />}
        <span className="absolute left-0 top-1/2 h-px w-2 bg-border/70" />
      </span>

      {hasChildren ? (
        <button
          type="button"
          onClick={onToggle}
          className="-ml-1 flex size-5 shrink-0 items-center justify-center rounded text-muted-foreground hover:text-foreground"
          aria-label={open ? "折叠" : "展开"}
          aria-expanded={open}
        >
          <ChevronRightIcon className={cn("size-3.5 transition-transform", open && "rotate-90")} />
        </button>
      ) : (
        <span className="-ml-1 size-5 shrink-0" />
      )}
      <button
        type="button"
        onClick={onSelect}
        className="flex min-w-0 flex-1 items-center gap-1.5 py-1 text-left"
        title={`${KIND_LABEL[node.kind] ?? node.kind} · ${node.label}`}
      >
        <Icon className={cn("size-3.5 shrink-0", KIND_TONE[node.kind] ?? "text-muted-foreground")} aria-hidden="true" />
        <span className={cn("min-w-0 truncate", selected && "font-medium")}>
          <Highlight text={node.display} keyword={keyword} />
        </span>
      </button>
      <span className="flex shrink-0 items-center gap-1 text-xs tabular-nums">
        {node.critical > 0 && (
          <span
            className="inline-flex min-w-4 items-center justify-center rounded bg-tone-red px-1 py-0.5 text-[12px] font-semibold leading-none text-white"
            title={`严重 ${node.critical}`}
          >
            {node.critical}
          </span>
        )}
        {node.high > 0 && (
          <span
            className="inline-flex min-w-4 items-center justify-center rounded border border-tone-red/50 bg-tone-red/10 px-1 py-0.5 text-[12px] font-medium leading-none text-tone-red"
            title={`高危 ${node.high}`}
          >
            {node.high}
          </span>
        )}
        <span className="text-muted-foreground" title={`共 ${node.total} 条漏洞`}>
          {node.total}
        </span>
      </span>
    </div>
  );
}
