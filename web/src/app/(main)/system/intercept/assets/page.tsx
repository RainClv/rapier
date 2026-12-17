"use client";

import { useEffect } from "react";

// 兼容旧路由：资产拦截已并入「拦截规则」页的「资产拦截」页签（#assets）。
// 静态导出下用客户端跳转，保留旧书签/外部链接可用。
export default function AssetInterceptRedirect() {
  useEffect(() => {
    window.location.replace("/system/intercept#assets");
  }, []);

  return null;
}
