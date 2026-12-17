"use client";

import * as React from "react";

import { CheckCircle2Icon, CircleDotIcon, RadarIcon, ShieldAlertIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { FrontierProjection } from "@/lib/types";

// 控制平面的人类投影（总纲 6.1）：人看到的与引擎决策同源，只是聚合粒度不同。
// 不铺 4 维 cell 全表——按手法类聚合盲区，给出下一步建议与人工介入点。
export function FrontierTab({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<FrontierProjection | null>(null);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let cancelled = false;
    const load = () => {
      api
        .taskFrontier(taskId)
        .then((d) => {
          if (cancelled) return;
          setData(d);
          setLoading(false);
        })
        .catch(() => {
          /* keep last good data */
        });
    };
    load();
    const timer = setInterval(() => {
      if (!document.hidden) void load();
    }, 10000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [taskId]);

  if (loading || !data) {
    return (
      <Card>
        <CardContent className="text-muted-foreground py-8 text-center text-sm">加载探索前沿…</CardContent>
      </Card>
    );
  }

  // reach 模式：后端返回 enabled=false，前端隐藏（存量任务零变化）。
  if (!data.enabled) {
    return (
      <Card>
        <CardContent className="py-12 text-center">
          <RadarIcon className="text-muted-foreground mx-auto mb-3 size-8" />
          <p className="text-sm font-medium">本任务未启用覆盖型控制平面</p>
          <p className="text-muted-foreground mt-1 text-xs">
            创建任务时选择 objective_mode=coverage 即可启用探索前沿视图
          </p>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {/* 收敛状态：与引擎停机判据同源的三条件 */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            {data.converged ? (
              <CheckCircle2Icon className="size-4 text-emerald-500" />
            ) : (
              <CircleDotIcon className="size-4 text-amber-500" />
            )}
            探索前沿
            <Badge variant={data.converged ? "default" : "secondary"}>{data.converged ? "已收敛" : "探索中"}</Badge>
          </CardTitle>
          <CardDescription>
            停机判据锚定探索前沿：未决 cell 不超过容差、且所有否定判定均有工件时才收敛（与引擎同源）
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-x-8 gap-y-2 text-sm">
          <span>
            未决 cell：<strong className="tabular-nums">{data.unknown_count}</strong> / {data.total_cells}
          </span>
          <span>
            容差：<strong className="tabular-nums">{data.tolerance ?? 0}</strong>
            {(data.tolerance ?? 0) > 0 && <span className="text-muted-foreground">（剩余未决 ≤ 容差即可收官）</span>}
          </span>
          {data.negated_no_proof > 0 && (
            <span className="flex items-center gap-1 text-amber-600">
              <ShieldAlertIcon className="size-3.5" />
              {data.negated_no_proof} 条否定判定缺工件（硬防线，收敛前需复核）
            </span>
          )}
          {!data.converged && data.converge_reason && (
            <span className="w-full text-amber-600">未收敛：{data.converge_reason}</span>
          )}
        </CardContent>
      </Card>

      {/* 盲区聚合：按手法类，不铺 4 维 cell */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">盲区分布</CardTitle>
          <CardDescription>按手法类聚合，代表 cell 可直接作为人工介入点</CardDescription>
        </CardHeader>
        <CardContent>
          {data.blind_spots.length === 0 ? (
            <p className="text-muted-foreground text-sm">当前无未决盲区</p>
          ) : (
            <div className="flex flex-col gap-3">
              {data.blind_spots.map((spot) => (
                <div key={spot.dimension} className="flex items-start justify-between gap-4 rounded-md border p-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="font-medium">{spot.dimension}</span>
                      <Badge variant="outline">{spot.unknown_count} 个未决</Badge>
                    </div>
                    <p className="text-muted-foreground mt-1 text-xs">{spot.advisory}</p>
                    {spot.top_assets.length > 0 && (
                      <p className="text-muted-foreground mt-1 text-xs">涉及资产：{spot.top_assets.join("、")}</p>
                    )}
                  </div>
                  <div className="shrink-0 text-right">
                    <p className="text-muted-foreground text-[12px]">代表 cell</p>
                    <p className="font-mono text-xs">#{spot.sample_cells.join(" #")}</p>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 下一步建议：与 planner 本轮看到的同源 cell */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">下一步建议</CardTitle>
          <CardDescription>与规划器本轮看到的探索前沿同源（按信息增益排序）</CardDescription>
        </CardHeader>
        <CardContent>
          {data.next_suggestions.length === 0 ? (
            <p className="text-muted-foreground text-sm">无待消解的 cell</p>
          ) : (
            <div className="flex flex-wrap gap-2">
              {data.next_suggestions.map((id) => (
                <Badge key={id} variant="secondary" className="font-mono">
                  cell #{id}
                </Badge>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
