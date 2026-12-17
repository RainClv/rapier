"use client";

import { useEffect, useRef } from "react";

// 认证页背景的「数字雨」。刻意写成无依赖的极简 canvas：
//   · 不做残影累积（不靠 fillRect 半透明擦除），避免把父容器的深空渐变越擦越黑；
//   · 每列维护一段短尾数组，逐帧清屏重绘，颜色与透明度完全可控；
//   · 速度按 px/s 折算 dt，120Hz 与 60Hz 屏观感一致；
//   · prefers-reduced-motion 下只画一帧静态图，不做任何动画；
//   · 标签页隐藏时挂起 rAF，回来再继续，不空转烧电。

const GLYPHS = "01ABCDEF#$%&*+=/<>[]{}".split("");
const COLUMN_WIDTH = 14;
const FONT_SIZE = 13;
const TRAIL = 14;

function pick(): string {
  return GLYPHS[Math.floor(Math.random() * GLYPHS.length)];
}

type Column = {
  y: number;
  speed: number;
  cells: string[];
};

export function MatrixRain({ className }: { readonly className?: string }) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvasEl = canvasRef.current;
    if (!canvasEl) return;
    const context = canvasEl.getContext("2d");
    if (!context) return;

    // 显式收窄为不可空类型：下面的绘制循环跑在 rAF / ResizeObserver 回调里，
    // TS 不会把 effect 作用域内的 null 判定带进闭包，这里用别名固化。
    const canvas: HTMLCanvasElement = canvasEl;
    const ctx: CanvasRenderingContext2D = context;

    // 跟随主题主色：从根元素读 --primary 的解析值（canvas 不认 var()）。
    let headColor = "rgba(196, 255, 255, 0.95)";
    let bodyColor = "rgba(34, 227, 255, 0.5)";
    const readThemeColors = () => {
      const probe = document.createElement("span");
      probe.style.cssText = "position:absolute;visibility:hidden;color:var(--primary);";
      document.body.appendChild(probe);
      const rgb = getComputedStyle(probe).color || "";
      probe.remove();
      const m = rgb.match(/rgba?\(([^)]+)\)/);
      if (m) {
        const [r, g, b] = m[1]
          .split(/[,\s]+/)
          .filter(Boolean)
          .map(Number);
        headColor = `rgba(${Math.min(255, r + 60)}, ${Math.min(255, g + 60)}, ${Math.min(255, b + 60)}, 0.95)`;
        bodyColor = `rgba(${r}, ${g}, ${b}, 0.5)`;
      }
    };
    readThemeColors();
    const themeObserver = new MutationObserver(readThemeColors);
    themeObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme-preset", "data-theme-mode", "class"],
    });

    const motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
    let columns: Column[] = [];
    let width = 0;
    let height = 0;
    let frame = 0;
    let last = 0;

    const seed = (initial: boolean): Column => ({
      // 首帧就铺满整屏（而不是全部堆在屏外再落下），避免首屏空一片；
      // 循环回收时才从上方屏外重新进入，接上"连续下落"的观感。
      y: initial ? Math.random() * height : -Math.random() * 240,
      speed: 24 + Math.random() * 56,
      cells: Array.from({ length: TRAIL }, pick),
    });

    function resize() {
      const host = canvas.parentElement;
      if (!host) return;
      const rect = host.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = Math.max(1, Math.floor(rect.width));
      height = Math.max(1, Math.floor(rect.height));
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const count = Math.ceil(width / COLUMN_WIDTH);
      columns = Array.from({ length: count }, () => seed(true));
    }

    function paint() {
      ctx.clearRect(0, 0, width, height);
      ctx.font = `${FONT_SIZE}px ui-monospace, SFMono-Regular, Menlo, monospace`;
      ctx.textBaseline = "top";

      for (let i = 0; i < columns.length; i++) {
        const col = columns[i];
        // 头部字符每帧滚动一位，形成「流动」而不是「整串平移」
        col.cells.unshift(pick());
        col.cells.length = TRAIL;

        for (let k = 0; k < TRAIL; k++) {
          const y = col.y - k * FONT_SIZE;
          if (y < -FONT_SIZE || y > height) continue;
          if (k === 0) {
            ctx.fillStyle = headColor;
          } else {
            const alpha = 1 - k / TRAIL;
            const base = bodyColor.replace(/,\s*[0-9.]+\)$/, `, ${(alpha * 0.5).toFixed(3)})`);
            ctx.fillStyle = base;
          }
          ctx.fillText(col.cells[k], i * COLUMN_WIDTH, y);
        }
      }
    }

    function step(now: number) {
      const dt = last === 0 ? 0 : Math.min((now - last) / 1000, 0.05);
      last = now;
      for (const col of columns) {
        col.y += col.speed * dt;
        if (col.y > height + TRAIL * FONT_SIZE) {
          Object.assign(col, seed(false));
        }
      }
      paint();
      frame = window.requestAnimationFrame(step);
    }

    function start() {
      if (frame !== 0) return;
      if (motionQuery.matches) {
        paint();
        return;
      }
      last = 0;
      frame = window.requestAnimationFrame(step);
    }

    function stop() {
      if (frame !== 0) {
        window.cancelAnimationFrame(frame);
        frame = 0;
      }
    }

    function onVisibility() {
      if (document.hidden) stop();
      else start();
    }

    function onMotionChange() {
      stop();
      start();
    }

    resize();
    paint();

    const observer = new ResizeObserver(() => {
      stop();
      resize();
      paint();
      start();
    });
    const host = canvas.parentElement;
    if (host) observer.observe(host);

    start();
    document.addEventListener("visibilitychange", onVisibility);
    motionQuery.addEventListener("change", onMotionChange);

    return () => {
      stop();
      observer.disconnect();
      themeObserver.disconnect();
      document.removeEventListener("visibilitychange", onVisibility);
      motionQuery.removeEventListener("change", onMotionChange);
    };
  }, []);

  return <canvas ref={canvasRef} aria-hidden className={className} />;
}
