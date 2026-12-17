import type { FindingAsset } from "@/lib/types";

// 漏洞列表里的资产只展示「主机」这一层，原因有三：
//  1. 后端给的 label 是 `METHOD url`（server/dto.go assetLabel），`GET https://`
//     前缀会吃掉大半可见宽度，表格里往往只显示到域名的一半；
//  2. 同一个主机下常有多个接口，逐条平铺会把冷门资产挤成三四行；
//  3. 完整条目（方法 + 完整 URL）更适合放在悬浮提示与详情抽屉里。
export interface AssetHostGroup {
  /** 归一化后的主机（小写），用作 React key。 */
  key: string;
  /** 展示用主机：`www.example.com` 或 `www.example.com:8443`。 */
  label: string;
  /** 该主机下聚合了多少条资产。 */
  count: number;
  /** 悬浮提示里的完整条目，每行一条。 */
  title: string;
}

// uniqueFindingAssets 按资产 id 去重并保持原顺序。findings.asset_ids 是 jsonb 数组、
// 没有唯一约束，同一个 id 可能被写进去两次；以 id 作 React key 渲染时这会直接撞 key
// （「Encountered two children with the same key」），展示上也是同一资产重复出现。
// 写入口已做归一，这里再兜一层，避免历史数据继续把问题带到页面上。
export function uniqueFindingAssets(assets?: FindingAsset[] | null): FindingAsset[] {
  const seen = new Set<string>();
  const out: FindingAsset[] = [];
  for (const asset of assets ?? []) {
    if (!asset) continue;
    // id 缺失（极少见的老数据）时退化成 type+label，至少不会把不同资产合并掉。
    const key = asset.id || `${asset.type}|${asset.label}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(asset);
  }
  return out;
}

// `GET https://host/path`、`https://host/path` 都能取出 host（含端口）。
const URL_HOST_RE = /^(?:[A-Za-z]+\s+)?https?:\/\/([^/?#\s]+)/;

// groupAssetHosts 把资产按主机归并：去方法前缀、同主机合并、保留完整条目做提示。
export function groupAssetHosts(assets?: FindingAsset[] | null): AssetHostGroup[] {
  const groups = new Map<string, { label: string; labels: Set<string> }>();
  for (const asset of assets ?? []) {
    const raw = (asset?.label ?? "").trim();
    if (!raw) continue;
    const host = URL_HOST_RE.exec(raw)?.[1] ?? raw;
    const key = host.toLowerCase();
    const hit = groups.get(key);
    if (hit) {
      hit.labels.add(raw);
      continue;
    }
    groups.set(key, { label: host, labels: new Set([raw]) });
  }
  return [...groups].map(([key, group]) => ({
    key,
    label: group.label,
    count: group.labels.size,
    title: [...group.labels].join("\n"),
  }));
}
