package server

import (
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/db"
)

// recoverOrphanIntercepts 在 Manager 启动时结算进程重启遗留的 pending。
// 超时是进程内 select timer（intercept.Intercept.Wait），重启即丢；等待 channel
// 随 worker 一起消失，DB 里 status='pending' 的记录无人结算，人工批准也唤不醒
// （Decide 先改 DB、再 resolve 进程内 channel，重启后 channel 不存在）。
//
// 这里按配置的 ask_timeout 作为统一上限：只结算超过该时长仍 pending 的记录，
// 未超时的保留（新 worker 可能仍在等，避免误杀在途审批）。ResolveIntercept 是
// 原子的（WHERE status='pending'），可安全重复调用。
//
// 只结算 DB 状态，不尝试唤醒已消失的 channel——那部分调用因重启本就返回了。
// 目的是清理队列、让历史与任务状态一致，不让僵尸 pending 永久占据审批列表
// 并卡住任务重试。
func recoverOrphanIntercepts(d *db.DB, askTimeoutSecs int, askAction string) {
	if d == nil || askTimeoutSecs <= 0 {
		return
	}
	if askAction != "allow" && askAction != "deny" {
		askAction = "deny" // 与默认 ask_timeout_action 一致
	}
	pendings, err := d.ListPendingIntercepts()
	if err != nil {
		log.Printf("[intercept] 孤儿回收：读取 pending 失败: %v", err)
		return
	}
	// 规则级超时开关：ask 决策若来自某条 timeout_enabled=false 的规则，HandleAsk
	// 会无限等待人工，根本没有超时语义——服务重启不能把这种仍在合法等待的
	// pending 按全局 ask_timeout 错误结算。规则已删除的同样保守跳过（语义未知）。
	// judge 发起的 ask（rule_id=nil）恒带超时（见 intercept.judgeVerdict），照常回收。
	ruleHasTimeout := map[int64]bool{}
	if rules, rerr := d.ListInterceptRules(); rerr == nil {
		for _, r := range rules {
			ruleHasTimeout[r.ID] = r.TimeoutEnabled
		}
	}
	cutoff := time.Now().Add(-time.Duration(askTimeoutSecs) * time.Second)
	action := askAction
	// ResolveIntercept 的 action 用 allow/deny，映射到 status。
	status := "denied"
	if action == "allow" {
		status = "allowed"
	}
	n := 0
	for _, p := range pendings {
		if p.Status != "pending" || p.CreatedAt.After(cutoff) {
			continue
		}
		// 带 rule_id 的审批按规则的 timeout_enabled 判定；规则缺失或显式关闭
		// 超时时不自动结算，保留给人工处理。
		if p.RuleID != nil && *p.RuleID > 0 {
			timed, known := ruleHasTimeout[*p.RuleID]
			if !known || !timed {
				continue
			}
		}
		ok, err := d.ResolveIntercept(p.ID, status, action,
			"服务重启后回收：原审批随进程重启丢失，按超时策略结算")
		if err != nil {
			log.Printf("[intercept] 孤儿回收：结算 #%d 失败: %v", p.ID, err)
			continue
		}
		if ok {
			n++
		}
	}
	if n > 0 {
		log.Printf("[intercept] 孤儿回收：结算 %d 条超时 pending（action=%s）", n, action)
	}
}

// settingOrInt 读取整型配置，缺失或非法时返回默认值。
func settingOrInt(d *db.DB, key string, def int) int {
	if d == nil {
		return def
	}
	v, ok, err := d.GetSetting(key)
	if ok && err == nil {
		if n, e := strconv.Atoi(strings.TrimSpace(v)); e == nil && n > 0 {
			return n
		}
	}
	return def
}

// settingOr 读取字符串配置，缺失时返回默认值。
func settingOr(d *db.DB, key, def string) string {
	if d == nil {
		return def
	}
	if v, ok, err := d.GetSetting(key); ok && err == nil && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}
