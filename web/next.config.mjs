import { fileURLToPath } from "node:url";

// 静态导出：`NEXT_EXPORT=1 next build` 产出纯静态目录到 web/out，可直接丢进
// nginx web 根目录运行。开发(next dev)不设该变量，保留 /api 反代与热更新。
const isExport = process.env.NEXT_EXPORT === "1";
/** @type {import('next').NextConfig} */
const nextConfig = {
  // 避免父目录的 lockfile 影响根目录推断及资源路径生成。
  turbopack: { root: fileURLToPath(new URL(".", import.meta.url)) },
  reactCompiler: true,
  // dev 资源（HMR）来源白名单：默认只放行回环，避免同网段任意主机接入
  // dev server 的 HMR 通道（可投递恶意更新模块在开发者浏览器执行代码）。
  // 需在局域网真机调试时，显式把该设备的固定 IP 加进来，不要用 "*.*.*.*"。
  allowedDevOrigins: ["127.0.0.1", "localhost"],
  compiler: {
    removeConsole: process.env.NODE_ENV === "production",
  },
  ...(isExport
    ? {
        // 纯静态导出：无 Node 运行时；图片不经优化；每个路由产出 <route>/index.html。
        output: "export",
        images: { unoptimized: true },
        trailingSlash: true,
      }
    : {
        // 开发：把 /api/* 反代到 Go 后端（默认 :8091，可用 RAPIER_API 覆盖）。
        async rewrites() {
          const backend = process.env.RAPIER_API ?? "http://localhost:8091";
          return [{ source: "/api/:path*", destination: `${backend}/api/:path*` }];
        },
      }),
};

export default nextConfig;
