"use client";

import { AssetTreeTab } from "./asset-tree-tab";

export function AssetsTab({ taskId }: { taskId: string }) {
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <AssetTreeTab taskId={taskId} />
    </div>
  );
}
