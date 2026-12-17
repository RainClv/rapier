import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";

// 需要登录才能进入的页面（已登录用户不应被踢回登录页）。
const AUTH_PAGES = ["/login", "/setup"];

export function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const token = request.cookies.get("rapier_token")?.value;
  const isAuthPage = AUTH_PAGES.some((p) => pathname === p || pathname.startsWith(`${p}/`));

  // 未登录 → 跳转登录页（改密页也需要 token，没 token 时同样回登录页）
  if (!token && !isAuthPage) {
    return NextResponse.redirect(new URL("/login", request.url));
  }

  // 已登录时访问登录/初始化页 → 回到平台选择分流（按已记住的平台进对应工作台）
  if (token && isAuthPage) {
    return NextResponse.redirect(new URL("/select-mode", request.url));
  }

  return NextResponse.next();
}

export const config = {
  // 跳过 Next.js 内部路由、API 路由、favicon 及 public/ 下的静态文件（含图片、字体等）
  matcher: [
    "/((?!_next/static|_next/image|favicon\\.ico|api/|.*\\.(?:png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|otf)$).*)",
  ],
};
