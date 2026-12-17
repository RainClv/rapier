package server

import (
	"fmt"
	"time"
)

// authzWindowBlockPrompt 是授权时间窗拦截时回给模型的提示文案。与 exec_mode /
// workflow_phase 的拦截文案一致：说明「本次没执行」，并给出可执行的出路（续期）。
func authzWindowBlockPrompt(reason string) string {
	return "【授权时间窗·工具未执行】" + reason +
		"。本次调用没有执行，请停止探测并结束本轮；写回已有发现（record_fact / report_finding 等）不受影响，" +
		"新的探测需要管理员在任务详情页续期/调整授权有效期后再发起。"
}

// authzWindowAllows 判定任务当前是否仍在其授权时间窗内（G3 授权时间窗）。
//
// start / end 为授权有效期的起止 unix 秒，0 = 该侧不限。now 为当前 unix 秒。
// now < start（授权尚未生效）或 now > end（授权已过期）时：写回类工具放行，让任务把
// 已经得到的结论落库收尾；其余工具拦截，禁止再发起新的探测。
//
// 与 deadline_at 的区别：deadline_at 是「跑多久」（first_run_at + timeout 的运行预算），
// 这里是「授权到何时」（外部授权书的绝对日历边界）。两者独立，缺一不可。
func authzWindowAllows(start, end int64, name string, now int64) (allowed bool, reason string) {
	if start > 0 && now < start {
		if budgetWritebackTools[name] {
			return true, ""
		}
		return false, fmt.Sprintf("授权尚未生效（授权开始于 %s）", time.Unix(start, 0).Local().Format(time.RFC3339))
	}
	if end > 0 && now > end {
		if budgetWritebackTools[name] {
			return true, ""
		}
		return false, fmt.Sprintf("授权已过期（授权截止于 %s）", time.Unix(end, 0).Local().Format(time.RFC3339))
	}
	return true, ""
}
