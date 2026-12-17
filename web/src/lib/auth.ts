const TOKEN_KEY = "rapier_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 天（秒）

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
  /** 是否仍在使用出厂默认密码——true 时后端会拦下所有业务接口。 */
  mustChange: boolean;
}

interface TokenPayload {
  sub?: string;
  must_change?: boolean;
}

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    return localStorage.getItem(TOKEN_KEY);
  },

  setToken(token: string): void {
    localStorage.setItem(TOKEN_KEY, token);
    // 同步写 cookie，供 Next.js middleware 服务端读取
    document.cookie = `${TOKEN_KEY}=${encodeURIComponent(token)}; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax`;
  },

  clearToken(): void {
    localStorage.removeItem(TOKEN_KEY);
    document.cookie = `${TOKEN_KEY}=; path=/; max-age=0`;
  },

  /**
   * 本地判断 token 是否还值得带着去主界面（三段 JWT 且 exp 未过期）。
   * 只做结构/过期检查，不验签——签名真伪由 /api 的 401 兜底。
   * 意义：残留的垃圾 token（手工写入、被篡改、已过期）若直接跳主界面，会被
   * 路由守卫 401 踢回登录页，而登录页又因"有 token"再跳出去，形成死循环。
   */
  isTokenUsable(token: string): boolean {
    const parts = token.split(".");
    if (parts.length !== 3) return false;
    try {
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"))) as { exp?: number };
      if (typeof payload.exp === "number" && payload.exp * 1000 <= Date.now()) return false;
      return true;
    } catch {
      return false;
    }
  },

  // 从 JWT payload 的 sub 字段解析当前用户，仅用于展示，不做签名验证。
  getCurrentUser(): CurrentUser | null {
    const token = this.getToken();
    if (!token) return null;
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      // base64url → base64
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"))) as TokenPayload;
      const username: string = payload.sub ?? "";
      return {
        id: "1",
        name: username,
        username,
        email: "",
        avatar: "",
        role: "管理员",
        mustChange: payload.must_change === true,
      };
    } catch {
      return null;
    }
  },
};
