"use client";

import * as React from "react";

/**
 * usePolling — visibility-aware 轮询。
 *
 * 后台标签页暂停轮询，切回前台立即补一次，避免多标签叠加把后端打爆。
 * 回调用 ref 持有，调用方无需为每次渲染重建 interval（依赖只认 ms/enabled）。
 *
 * 用法（替代裸 setInterval）：
 *   usePolling(() => void load(), 5000, [taskId]);
 *   // third arg 是额外依赖：变化时重置计时器（等价原 useEffect 的依赖数组语义）
 */
export function usePolling(callback: () => void, intervalMs: number, deps: React.DependencyList = [], enabled = true) {
  const cbRef = React.useRef(callback);
  cbRef.current = callback;

  React.useEffect(() => {
    if (!enabled || intervalMs <= 0) return;
    let timer: ReturnType<typeof setInterval> | undefined;

    const start = () => {
      if (timer !== undefined) return;
      // 可见时先补一次，再进入常规节奏——切回前台能立刻看到新数据。
      cbRef.current();
      timer = setInterval(() => cbRef.current(), intervalMs);
    };
    const stop = () => {
      if (timer !== undefined) {
        clearInterval(timer);
        timer = undefined;
      }
    };
    const onVisibility = () => {
      if (document.hidden) stop();
      else start();
    };

    if (!document.hidden) start();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [intervalMs, enabled, ...deps]);
}
