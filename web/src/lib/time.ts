/**
 * 全站统一的时间显示口径（DESIGN-SPEC §十「数字右对齐、时间格式统一」）。
 *
 * 修改前 8 个文件各写一份 toLocaleString，产出并存四种形态：
 * `12/15 16:56:36`（流量、审批台账）、`12/15 16:56`（审计报告）、
 * `12月15日 16:56`（审计对话）、任务列表手写的 `12-14 12:43`。
 * 同一屏里两种日期分隔符，读的人会以为是两个不同字段。
 *
 * 口径：
 * - `fmtStamp`    → `12-15 16:56`，列表 / 表格 / 卡片；跨年时自动补成 `2025-12-15 16:56`
 * - `fmtStampSec` → `12-15 16:56:36`，审计台账 / 流量取证——秒是证据的一部分，不能省
 * - 统一 dash 分隔 + 24 小时制，与任务列表既有的手写格式对齐
 *
 * 时区沿用浏览器本地时区（与后端 time.Local 一致），不做隐式换算：显示的时间
 * 必须就是操作员当时看到的时间，换算会让人对不上日志。
 */

const pad = (n: number): string => String(n).padStart(2, "0");

/** 接受 ISO 串 / unix 秒 / unix 毫秒 / Date；无法解析时返回 null。 */
function parse(value?: string | number | Date | null): Date | null {
  if (value === null || value === undefined || value === "") return null;
  let d: Date;
  if (value instanceof Date) {
    d = value;
  } else if (typeof value === "number") {
    // 秒与毫秒两种后端口径都见过：<1e12 视为 unix 秒。
    d = new Date(value < 1e12 ? value * 1000 : value);
  } else {
    d = new Date(value);
  }
  return Number.isNaN(d.getTime()) ? null : d;
}

/** `12-15 16:56`（跨年补年份）。列表与单元格的默认口径。 */
export function fmtStamp(value?: string | number | Date | null): string {
  const d = parse(value);
  if (!d) return "—";
  const sameYear = d.getFullYear() === new Date().getFullYear();
  const date = `${sameYear ? "" : `${d.getFullYear()}-`}${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  return `${date} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** `12-15 16:56:36`。台账、取证与需要精确定序的场合。 */
export function fmtStampSec(value?: string | number | Date | null): string {
  const d = parse(value);
  if (!d) return "—";
  return `${fmtStamp(d)}:${pad(d.getSeconds())}`;
}

/** 纯日期，`12-15`。用于「最后更新」这类只要天的位置。 */
export function fmtDay(value?: string | number | Date | null): string {
  const d = parse(value);
  if (!d) return "—";
  const sameYear = d.getFullYear() === new Date().getFullYear();
  return `${sameYear ? "" : `${d.getFullYear()}-`}${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}
