"use client";

import { useEffect } from "react";

// 兼容旧路由：工具执行已并入「工具」页的「工具执行」页签（#commands）。
// 静态导出下用客户端跳转，保留旧书签/外部链接可用。
export default function CommandsRedirect() {
  useEffect(() => {
    window.location.replace("/system/tools#commands");
  }, []);

  return null;
}
