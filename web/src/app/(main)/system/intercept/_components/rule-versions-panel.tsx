"use client";

// 规则版本：拍当前基线、按版本回看规则集快照。
// 规则本体在拦截规则页，版本快照也跟过来——不隔着「治理中心」看自己的东西。

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { RuleVersion } from "@/lib/types";

const KIND_LABEL: Record<string, string> = {
  "config.baseline": "配置基线",
  "baseline.captured": "规则基线",
  "rule.created": "规则创建",
  "rule.updated": "规则修改",
  "rule.deleted": "规则删除",
  "rule.toggled": "规则启停",
};

export function RuleVersionsPanel({ scope }: { scope: string }) {
  const [items, setItems] = React.useState<RuleVersion[]>([]);
  const [loading, setLoading] = React.useState(false);
  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      setItems((await api.governanceRuleVersions(scope)).items);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "加载版本失败");
    } finally {
      setLoading(false);
    }
  }, [scope]);
  React.useEffect(() => {
    void load();
  }, [load]);
  async function capture() {
    try {
      await api.governanceCaptureBaseline(scope);
      toast.success("基线已拍入治理链");
      await load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "拍基线失败");
    }
  }
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <p className="text-muted-foreground text-xs">当前 scope：{scope} · 每条即一个版本，id 即版本号</p>
        <Button size="sm" onClick={() => void capture()} disabled={loading}>
          拍当前基线
        </Button>
      </div>
      <div className="max-h-[520px] overflow-auto rounded-md border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-16">版本</TableHead>
              <TableHead className="w-36">时间</TableHead>
              <TableHead className="w-24">动作</TableHead>
              <TableHead>操作者</TableHead>
              <TableHead>说明</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {items.length === 0 ? (
              <TableRow>
                <TableCell colSpan={5} className="text-muted-foreground text-center text-xs">
                  尚无版本，点"拍当前基线"开始
                </TableCell>
              </TableRow>
            ) : (
              items.map((v) => (
                <TableRow key={v.event_id}>
                  <TableCell className="font-mono text-[12px]">#{v.event_id}</TableCell>
                  <TableCell className="text-muted-foreground font-mono text-[12px]">{v.ts}</TableCell>
                  <TableCell className="text-[12px]">{KIND_LABEL[v.kind] || v.kind}</TableCell>
                  <TableCell className="text-[12px]">{v.actor}</TableCell>
                  <TableCell
                    className="text-muted-foreground font-mono text-[12px]"
                    title={JSON.stringify({ before: v.before, after: v.after }, null, 2)}
                  >
                    {v.detail || "快照可查"}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>
    </div>
  );
}
