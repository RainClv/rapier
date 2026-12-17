"use client";

import { useEffect } from "react";

// 兼容旧路由：治理中心已并入「拦截规则」页的「治理中心」页签（#governance）。
// 静态导出下用客户端跳转，保留旧书签/外部链接可用。
export default function GovernanceRedirect() {
  useEffect(() => {
    window.location.replace("/system/intercept#governance");
  }, []);

  return null;
}
