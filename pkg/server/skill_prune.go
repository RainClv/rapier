package server

import (
	"log"
	"os"
	"path/filepath"

	"github.com/RainClv/rapier/pkg/db"
)

// pruneStaleSkills 清掉"技能目录已经不存在"的 agent_skill_visibility 行。
//
// seedBuiltinSkillVisibility 是 ON CONFLICT DO NOTHING（只加不删），所以从
// skills/ 删掉一个技能后，库里会留下幽灵行：技能页的计数把它算进去、点开却是
// 空的，按 agent 统计的"可见技能数"也跟着虚高。
//
// 判据是**磁盘上有没有这个目录**，不是 builtinSkillVisibility 白名单——用户自建
// 技能同样落盘在 skillDir 下，用白名单会把用户自己开的开关删掉。
//
// 一次性执行（settings 标记），不做成每次启动都扫：万一 skillDir 挂在可移动盘或
// 网络盘上、启动时没挂上，每轮扫描会把整张表删空。名单过少时按"读目录失败"处理。
func pruneStaleSkills(pg *db.DB, skillDir string) {
	const (
		flagKey           = "skill_visibility_prune_v1"
		minSkillsForPrune = 8 // 正常发行版有近百个技能，少于这个数一定是目录不对
	)
	if v, _, _ := pg.GetSetting(flagKey); v == "done" {
		return
	}
	entries, err := os.ReadDir(skillDir)
	if err != nil {
		log.Printf("[skill] 陈旧可见性清理跳过：读不到技能目录 %s: %v", skillDir, err)
		return
	}
	present := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		// 只有带 SKILL.md 的目录才算技能，与 norma 的加载条件一致；
		// 否则残目录会被当成"存在的技能"，反而挡住了清理。
		if _, statErr := os.Stat(filepath.Join(skillDir, e.Name(), "SKILL.md")); statErr != nil {
			continue
		}
		present = append(present, e.Name())
	}
	if len(present) < minSkillsForPrune {
		log.Printf("[skill] 陈旧可见性清理跳过：只扫到 %d 个技能，疑似目录未就绪", len(present))
		return
	}
	n, err := pg.PruneSkillVisibilityExcept(present)
	if err != nil {
		log.Printf("[skill] 陈旧可见性清理失败: %v", err)
		return
	}
	if err := pg.SetSetting(flagKey, "done"); err != nil {
		log.Printf("[skill] 清理标记写入失败（下次启动会重试）: %v", err)
		return
	}
	if n > 0 {
		log.Printf("[skill] 已清理 %d 条陈旧可见性行（对应技能目录已删除）", n)
	}
}
