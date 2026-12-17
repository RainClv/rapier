package server

import (
	"strconv"
	"strings"

	"github.com/RainClv/rapier/pkg/codeaudit"
)

// CodeAuditConfig 读取 P1-M2 的白盒审计设置。每次调用都现读 settings，改配置
// 无需重建 agent。坏值一律收敛到安全默认：开关关、后端 builtin、白名单为空。
func (m *Manager) CodeAuditConfig() codeaudit.Config {
	cfg := codeaudit.Config{Backend: "builtin", TimeoutSec: 120}
	if m == nil || m.pg == nil {
		return cfg
	}
	cfg.Enabled = m.pg.GetBool(settingCodeAuditOn, false)
	if v, ok, err := m.pg.GetSetting(settingCodeAuditBackend); err == nil && ok {
		if strings.TrimSpace(v) == "semgrep" {
			cfg.Backend = "semgrep"
		}
	}
	if v, ok, err := m.pg.GetSetting(settingCodeAuditRoots); err == nil && ok {
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' }) {
			if part = strings.TrimSpace(part); part != "" {
				cfg.Roots = append(cfg.Roots, part)
			}
		}
	}
	if v, ok, err := m.pg.GetSetting(settingCodeAuditTimeout); err == nil && ok {
		if n, perr := strconv.Atoi(strings.TrimSpace(v)); perr == nil && n > 0 {
			cfg.TimeoutSec = n
		}
	}
	if v, ok, err := m.pg.GetSetting(settingCodeAuditImage); err == nil && ok {
		cfg.Image = strings.TrimSpace(v)
	}
	return cfg
}
