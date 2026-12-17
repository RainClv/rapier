package server

import (
	"crypto/sha256"
	"encoding/hex"
	"log"
	"strings"
	"time"

	"github.com/RainClv/rapier/pkg/agent"
	"github.com/RainClv/rapier/pkg/db"
	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/pkg/llmpool"
)

// LLM 轮询(故障转移)的服务端接线：
//   - 全局激活配置这条路径(agent 未绑定、任务未 pin)才轮询;
//   - 绑定/pin 的路径默认独占该配置,失败即失败(可由 llm_pool_bind_fallback 打开兜底);
//   - 链序 = 激活配置 → 其余按 priority DESC,排除 pool_exclude 的;
//   - 熔断状态进程级共享(s.llmHealth),重建 pool 不清空。

// newLLMHealthRegistry builds the process-wide circuit-breaker registry, mirroring
// state into PG so a cooling-off window survives a restart. Writes are async and
// best-effort — the in-memory copy is authoritative.
func newLLMHealthRegistry(pg *db.DB) *llmpool.Registry {
	if pg == nil {
		return llmpool.NewRegistry(nil, nil)
	}
	persist := func(id int64, st llmpool.State) {
		h := db.LLMHealth{ProfileID: id, Fails: st.Fails, Trips: st.Trips, LastError: st.LastError}
		if !st.OpenUntil.IsZero() {
			t := st.OpenUntil
			h.OpenUntil = &t
		}
		go func() {
			if err := pg.SaveLLMHealth(h); err != nil {
				log.Printf("[llmpool] 熔断状态落库失败: %v", err)
			}
		}()
	}
	forget := func(id int64) {
		go func() { _ = pg.ClearLLMHealth(id) }()
	}
	reg := llmpool.NewRegistry(persist, forget)
	// Restore only windows that haven't expired (LoadLLMHealth filters), so a
	// profile that finished cooling while we were down comes back healthy.
	if rows, err := pg.LoadLLMHealth(); err == nil {
		for _, h := range rows {
			st := llmpool.State{Fails: h.Fails, Trips: h.Trips, LastError: h.LastError, LastAt: h.LastAt}
			if h.OpenUntil != nil {
				st.OpenUntil = *h.OpenUntil
			}
			reg.Restore(h.ProfileID, st)
			log.Printf("[llmpool] 恢复熔断状态: 配置 #%d 冷却至 %s", h.ProfileID, st.OpenUntil.Format(time.RFC3339))
		}
	}
	return reg
}

// poolMember builds one chain member from a profile, reusing the per-profile
// provider cache so every agent pointing at the same profile shares one provider
// (hence one rate limiter). Returns nil when the profile can't be built.
func (s *Server) poolMember(p *db.LLMProfile, rank int) *llmpool.Member {
	prov, cfg, ok := s.providerForProfile(p.ID)
	if !ok {
		return nil
	}
	return &llmpool.Member{
		ID: p.ID, Name: p.Name, Model: p.Model, Format: p.Format,
		Priority: p.Priority, Active: p.IsDefault, Rank: rank,
		WindowTokens: cfg.CompactionWindow(), Endpoint: failureDomain(p), Prov: prov,
	}
}

// failureDomain 返回该 profile 的故障域标识：base_url + model + format + 凭据身份。
//
// 故障域回答的问题不是「连到哪个地址」，而是「这两个配置的失败是否同源」。
// 同一个网关 + 同一个模型 + **同一把 key** 才是同一个故障源——切过去只是把
// 同一个死连接再踩一遍，白烧一次往返还多一个熔断计数。池子据此在失败后跳过
// 同域成员（见 llmpool.Pool.Stream/Complete）。
//
// 但同网关 + 同模型 + **不同 key** 是两条独立的账号/额度通道：一把 key 欠费
// (insufficient_quota) 时另一把往往仍然可用。旧实现只按 base_url|model|format
// 划域，把同网关下两把不同 key 当成同一故障源，于是一把欠费就把另一把也跳过，
// 明明有可用配置却报「所有配置均不可用」，引擎据此暂停整个任务。profile 1/2
// 同指 ai.nccsec.cn/v1 但用不同账号就是活生生的例子。这里把 key 身份纳入域，
// 让额度类故障能真正 failover 到另一把 key。
//
// 凭据身份用 SHA-256 前 8 字节的十六进制表示，不把明文 key 拼进域标识——域
// 标识会出现在故障转移日志里。key 为空（理论上不会进入轮询链，见 PoolProfiles）
// 时用一个固定标记，仍按「空凭据」聚成同一域。
func failureDomain(p *db.LLMProfile) string {
	if p == nil {
		return ""
	}
	// 尾斜杠不影响实际端点（https://gw/v1 与 https://gw/v1/ 是同一网关），
	// 一并裁掉，避免只因书写差异被误判成两个故障域。
	base := strings.TrimRight(strings.TrimSpace(strings.ToLower(p.BaseURL)), "/")
	keyID := "nokey"
	if p.APIKey != "" {
		sum := sha256.Sum256([]byte(p.APIKey))
		keyID = hex.EncodeToString(sum[:8])
	}
	return base + "|" + p.Model + "|" + p.Format + "|" + keyID
}

// poolRank decides a profile's rank in the failover chain. Every active profile
// shares RankActive so rotateGroups takes turns leading with them — multiple
// activated configs genuinely round-robin instead of one head plus standbys.
// Non-active profiles keep their configured priority as failover backups.
func poolRank(p *db.LLMProfile) int {
	if p.IsDefault {
		return llmpool.RankActive
	}
	return p.Priority
}

// poolChain reads the failover chain from the DB. headID/headProv/headCfg describe
// the member that seeds the chain — the active representative on the normal path,
// or an explicitly bound one when bound-profile fallback is on. The head is
// passed in (rather than resolved through the cache) so applyLLM's already-built
// provider is reused instead of duplicated. Other active profiles share the same
// rank and rotate with it.
//
// Returns nil when failover is off or the chain has fewer than two usable members
// — callers then use the bare provider, which is byte-for-byte the old behavior.
func (s *Server) poolChain(headID int64, headProv llm.Provider, headCfg agent.Config) *llmpool.Pool {
	if s.m == nil || s.m.pg == nil || !s.m.LLMPoolEnabled() {
		return nil
	}
	profs, err := s.m.pg.PoolProfiles()
	if err != nil {
		log.Printf("[llmpool] 读取轮询链失败: %v", err)
		return nil
	}
	var head *db.LLMProfile
	for _, p := range profs {
		if p.ID == headID {
			head = p
			break
		}
	}
	if head == nil { // head excluded from the chain (bound + pool_exclude) — still leads
		if p, err := s.m.pg.ProfileByID(headID); err == nil && p != nil {
			head = p
		} else {
			return nil
		}
	}
	members := []*llmpool.Member{{
		ID: head.ID, Name: head.Name, Model: head.Model, Format: head.Format,
		Priority: head.Priority, Active: head.IsDefault, Rank: poolRank(head),
		WindowTokens: headCfg.CompactionWindow(), Endpoint: failureDomain(head), Prov: headProv,
	}}
	for _, p := range profs {
		if p.ID == headID {
			continue
		}
		// 多激活：每个激活配置都与 head 共享 RankActive，rotateGroups 会让它们
		// 轮流打头（真正分摊额度），非激活配置仍按 priority 作为故障备胎。
		if m := s.poolMember(p, poolRank(p)); m != nil {
			members = append(members, m)
		}
	}
	if len(members) < 2 {
		return nil // nothing to fail over to
	}
	return llmpool.New(members, s.llmHealth)
}

// poolForActive wraps the globally-active provider in the failover chain. Returns
// prov unchanged when failover is off or there's nothing to fall back to.
func (s *Server) poolForActive(activeID int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	pool := s.poolChain(activeID, prov, cfg)
	if pool == nil {
		return prov
	}
	names := make([]string, 0, len(pool.Members()))
	for _, m := range pool.Members() {
		names = append(names, m.Name+"/"+m.Model)
	}
	log.Printf("[llmpool] LLM 轮询已启用，链路(%d): %v", len(names), names)
	return pool
}

// poolForBinding wraps a BOUND profile's provider so it falls back to the chain.
// Only active when both the failover master switch and the bound-fallback switch
// are on; otherwise a bound profile stays exclusive (fails hard), which is the
// default and the documented precedence.
func (s *Server) poolForBinding(id int64, prov llm.Provider, cfg agent.Config) llm.Provider {
	if s.m == nil || !s.m.LLMPoolEnabled() || !s.m.LLMPoolBindFallback() {
		return prov
	}
	if pool := s.poolChain(id, prov, cfg); pool != nil {
		return pool
	}
	return prov
}

// LLMPoolMemberStatus is one chain entry as shown in the UI.
type LLMPoolMemberStatus struct {
	ProfileID string `json:"profile_id"`
	Name      string `json:"name"`
	Model     string `json:"model"`
	Format    string `json:"format"`
	Priority  int    `json:"priority"`
	Active    bool   `json:"active"`   // is the globally-activated profile
	Excluded  bool   `json:"excluded"` // pool_exclude — not a failover target
	// Health: state is "ok" | "degraded" (failing but not tripped) | "tripped".
	State        string `json:"state"`
	Fails        int    `json:"fails"`
	Trips        int    `json:"trips"`
	CooldownSecs int    `json:"cooldown_secs"` // remaining cooling-off seconds; 0 = none
	LastError    string `json:"last_error,omitempty"`
	LastAt       string `json:"last_at,omitempty"`
}

// llmPoolStatus reports the whole picture for the LLM page: whether failover is
// on, the resolved chain order, and each profile's breaker state. Excluded
// profiles are listed too (flagged), so the user can see why one isn't in line.
func (s *Server) llmPoolStatus() map[string]any {
	out := map[string]any{
		"enabled":       false,
		"bind_fallback": false,
		"chain":         []LLMPoolMemberStatus{},
	}
	if s.m == nil || s.m.pg == nil {
		return out
	}
	out["enabled"] = s.m.LLMPoolEnabled()
	out["bind_fallback"] = s.m.LLMPoolBindFallback()

	all, err := s.m.pg.ListProfiles()
	if err != nil {
		return out
	}
	health := s.llmHealth.Snapshot()
	now := time.Now()
	// Chain order: active first, then priority DESC / id ASC — the same ordering
	// PoolProfiles applies, recomputed here so excluded ones can be shown in place.
	chain := make([]LLMPoolMemberStatus, 0, len(all))
	for _, p := range all {
		st := health[p.ID]
		m := LLMPoolMemberStatus{
			ProfileID: i64s(p.ID), Name: p.Name, Model: p.Model, Format: p.Format,
			Priority: p.Priority, Active: p.IsDefault, Excluded: p.PoolExclude,
			State: "ok", Fails: st.Fails, Trips: st.Trips,
			LastError: st.LastError,
		}
		if st.Open() {
			m.State = "tripped"
			m.CooldownSecs = int(st.OpenUntil.Sub(now).Seconds()) + 1
		} else if st.Fails > 0 {
			m.State = "degraded"
		}
		if !st.LastAt.IsZero() {
			m.LastAt = st.LastAt.Format(time.RFC3339)
		}
		chain = append(chain, m)
	}
	sortPoolStatus(chain)
	out["chain"] = chain
	out["timeouts"] = s.llmTimeoutStatus()
	return out
}

// llmTimeoutStatus reports the effective call/idle guards plus how often the
// idle guard actually fired (from run_events). Operators need the hit count to
// judge whether 180s is right for their gateways or is killing slow streams.
func (s *Server) llmTimeoutStatus() map[string]any {
	call, idle := agent.LLMTimeoutSettings()
	out := map[string]any{
		"call_secs":    int(call / time.Second),
		"idle_secs":    int(idle / time.Second),
		"idle_hits_7d": 0,
	}
	if s.m == nil || s.m.pg == nil {
		return out
	}
	if n, err := s.m.pg.RunEventCount(db.RunEventLLMIdleTimeout, 7); err == nil {
		out["idle_hits_7d"] = n
	}
	if detail, at, err := s.m.pg.LatestRunEventDetail(db.RunEventLLMIdleTimeout); err == nil && !at.IsZero() {
		out["last_idle_at"] = at.Format(time.RFC3339)
		out["last_idle_detail"] = detail
	}
	return out
}

// sortPoolStatus orders the status rows exactly like the live chain: active first,
// then priority DESC, then id ASC (the incoming slice is already id-ordered, so a
// stable insertion sort on the first two keys is enough).
func sortPoolStatus(in []LLMPoolMemberStatus) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && poolLess(in[j], in[j-1]); j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

func poolLess(a, b LLMPoolMemberStatus) bool {
	if a.Active != b.Active {
		return a.Active
	}
	return a.Priority > b.Priority
}
