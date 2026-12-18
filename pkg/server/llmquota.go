package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/RainClv/rapier/internal/norma/llm"
	"github.com/RainClv/rapier/pkg/db"
)

const (
	// quotaProbeTTL 是任务链里配额耗尽标记的自愈窗口。到期后允许一次真实但极小
	// 的探活请求；凭据在进程外被修好（充值、网关轮换 key）后可以自动复活，不必
	// 等人工改配置。与 llmBreakTTL 同量级，避免刚失败就反复打供应商。
	quotaProbeTTL = 5 * time.Minute
	// quotaProbeTick 只决定扫描节奏；真正限制请求量的是 TTL 和每轮上限。
	quotaProbeTick = 30 * time.Second
	// 单次探活最多等这么久，避免一个卡住的 provider 拖住整个调度器。
	quotaProbeTimeout = 15 * time.Second
	// 一轮最多探几个不同配置，防止数据库里一堆积压标记引发请求风暴。
	quotaProbeMaxPerTick = 2
)

// quotaProbeLoop runs alongside the P3 scheduler. It starts with one immediate
// sweep so a stale marker left by a previous process can recover right after a
// restart, then polls at quotaProbeTick.
func (s *Server) quotaProbeLoop(ctx context.Context) {
	s.probeExpiredQuotaProfiles(ctx)
	t := time.NewTicker(quotaProbeTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.probeExpiredQuotaProfiles(ctx)
		}
	}
}

// probeExpiredQuotaProfiles fans out at most quotaProbeMaxPerTick liveness
// probes. Profiles are deduplicated by id: one credential may appear in many
// task chains, but a single HTTP probe decides all of them.
func (s *Server) probeExpiredQuotaProfiles(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	due, err := s.m.pg.DueQuotaExhaustedProfiles(quotaProbeTTL, quotaProbeMaxPerTick)
	if err != nil {
		log.Printf("[llm-quota] 扫描到期配额标记失败: %v", err)
		return
	}
	for _, item := range due {
		s.quotaProbeMu.Lock()
		if s.quotaProbing == nil {
			s.quotaProbing = map[int64]bool{}
		}
		if s.quotaProbing[item.ProfileID] {
			s.quotaProbeMu.Unlock()
			continue
		}
		s.quotaProbing[item.ProfileID] = true
		s.quotaProbeMu.Unlock()
		go func(profileID int64) {
			defer func() {
				s.quotaProbeMu.Lock()
				delete(s.quotaProbing, profileID)
				s.quotaProbeMu.Unlock()
			}()
			s.probeOneQuotaProfile(ctx, profileID)
		}(item.ProfileID)
	}
}

// probeQuotaProvider performs one minimal completion. Complete (not Stream)
// keeps the probe cheap and deterministic: an empty reply is already treated as
// an error by the SDK, so a nil error means the credential is usable again.
func probeQuotaProvider(ctx context.Context, prov llm.Provider) error {
	msg, _, _, err := prov.Complete(ctx, llm.CompletionRequest{
		System:    []string{"这是配额探活请求。只回复 OK 两个字，不要解释。"},
		Messages:  []llm.Message{llm.UserText("ping")},
		MaxTokens: 32,
		Thinking:  "disabled",
	})
	if err != nil {
		return err
	}
	// Stream() rejects empty completions, Complete() does not. Some gateways
	// answer 200 with an empty body when out of credit, so the probe must apply
	// the same check itself instead of reviving on a false positive.
	if strings.TrimSpace(msg.Text()) == "" {
		return llm.ErrEmptyCompletion
	}
	return nil
}

func (s *Server) probeOneQuotaProfile(ctx context.Context, profileID int64) {
	prov, _, ok := s.providerForProfile(profileID)
	if !ok {
		// A deleted profile cascades its chain rows away; nothing to revive.
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, quotaProbeTimeout)
	defer cancel()
	err := probeQuotaProvider(probeCtx, prov)
	if err != nil {
		reason := summarizeLLMError(err)
		if postponeErr := s.m.pg.PostponeQuotaProbe(profileID, reason); postponeErr != nil {
			log.Printf("[llm-quota] 配置 #%d 探活失败且顺延标记失败: %v", profileID, postponeErr)
		}
		log.Printf("[llm-quota] 配置 #%d 探活未通过，%s 后重试: %s", profileID, quotaProbeTTL, reason)
		return
	}

	reseated, err := s.m.pg.ReviveQuotaExhaustedProfile(profileID)
	if err != nil {
		log.Printf("[llm-quota] 配置 #%d 探活成功但复活任务链失败: %v", profileID, err)
		return
	}
	if len(reseated) == 0 {
		log.Printf("[llm-quota] 配置 #%d 已恢复；无游标耗尽的任务需要重接", profileID)
		return
	}
	for _, taskID := range reseated {
		id := strconv.FormatInt(taskID, 10)
		t, ok := s.m.Task(id)
		if !ok {
			continue
		}
		reopened, reopenErr := t.Store.ReopenIntentsByBlockedReason(db.IntentBlockedLLMQuota)
		if reopenErr != nil {
			log.Printf("[llm-quota] 任务 %s 重开配额受阻意图失败: %v", id, reopenErr)
		}
		// 自动暂停的任务在这里真正恢复运行（而不只是清熔断）：额度恢复以后还停在
		// 暂停态，等于要人再点一次，违背探活自愈的目的。
		s.resumeTaskAfterLLMRecoveryWith(t, fmt.Sprintf(
			"配额探活成功：配置 #%d 已恢复，%d 条受阻意图重新入队，任务已自动继续", profileID, reopened))
		log.Printf("[llm-quota] 任务 %s 已重新接入配置 #%d，重开 %d 条意图", id, profileID, reopened)
	}
	// Let the FIFO reconciler notice a now-runnable, still-queued task.
	go s.reconcileConcurrency()
}
