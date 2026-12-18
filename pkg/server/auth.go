package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/RainClv/rapier/pkg/db"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	authUserKey    = "auth.username"
	jwtTTL         = 7 * 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// 会话吊销（P5-4）：两态都存 settings 表，避免为会话管理另建表。
	// revokeBeforeKey 是「吊销全部会话」的哨兵——iat 早于该 unix 秒的 token 一律失效，
	// 管理员主动踢掉所有会话但不轮换签名密钥（重新登录即可拿新 token）。
	// revokedJtiKey 是「吊销单个会话」的精确失效——逗号分隔的 jti 列表。
	revokeBeforeKey = "auth.revoke_before"
	revokedJtiKey   = "auth.revoked_jti"

	// setup 抢占防护（P5-4）：未初始化期间 authInit 必须带一次性 token。
	// token 落盘在 keyDir（0600，与 jwt.key 同级，不在可浏览工作区）。
	setupTokenFilename = "setup.token"

	// 出厂初始口令随机生成并落盘（体检报告 P1-4）：不再把口令硬编码在源码与前端
	// 产物里。首次启动生成 18 位随机口令写入 keyDir/initial_password（0600，
	// 与 jwt.key 同策略），重启复用；管理员改密后该文件仍在但已不再匹配哈希，
	// must_change 自动消失。口令只通过 authStatus 在 must_change 期间回给前端。
	initialPasswordFilename = "initial_password"
	initialPasswordBytes    = 18

	// 下限与 setup 页的前端校验一致——校验只放在前端等于没放，直接打 API 就能
	// 绕过。上限是 bcrypt 的硬限制：超过 72 字节 GenerateFromPassword 会返回
	// ErrPasswordTooLong，提前挡掉好过让用户收到一句含义不明的「密码加密失败」。
	minPasswordRunes = 8
	maxPasswordBytes = 72
)

// DefaultUsername 是固定的管理员用户名，不可自定义。
//
// 锁定而非开放自定义：单用户单机部署里，改用户名会让运维账号认知、脚本默认
// 凭据、文档登录说明三处同时漂移，收益却几乎为零。值本身必须是英文、且短到
// 好记——登录框里填中文用户名是常见的踩坑点。
const DefaultUsername = "rapier"

// 出厂初始口令不再硬编码在源码里（体检报告 P1-4）：首次启动随机生成，落盘到
// keyDir/initial_password（0600，与 jwt.key 同策略）。判定"是否仍在用初始口令"
// 的方式仍是拿当前密码哈希去比对这个文件里的值，而不是另存标志位——标志位可能被
// 外部改动（reset-password.sh、备份还原）而与实际密码脱节，直接比对哈希没有这种
// 漂移可能。管理员改密后哈希不再匹配，must_change 自动消失，文件保留作审计留痕。

// initialPasswordPath 返回初始口令文件路径（keyDir 下，与 jwt.key 同级）。
func initialPasswordPath(keyDir string) string {
	return filepath.Join(keyDir, initialPasswordFilename)
}

// loadOrCreateInitialPassword 读取初始口令；不存在时用随机字节生成并 0600 落盘。
// 幂等：已存在则原样复用，保证重启后 must_change 判定与首次写入的哈希一致。
func loadOrCreateInitialPassword(keyDir string) (string, error) {
	path := initialPasswordPath(keyDir)
	if data, err := os.ReadFile(path); err == nil {
		if pwd := strings.TrimSpace(string(data)); pwd != "" {
			return pwd, nil
		}
	}
	pwd, err := randomToken(initialPasswordBytes)
	if err != nil {
		return "", fmt.Errorf("generate initial password: %w", err)
	}
	if err := os.WriteFile(path, []byte(pwd), 0o600); err != nil {
		return "", fmt.Errorf("write initial password: %w", err)
	}
	return pwd, nil
}

// readInitialPassword 只读取（不生成）初始口令。文件缺失/为空返回空串——
// 此时 must_change 判定为 false，避免把"读不到"误当成"还在用初始口令"而
// 反复提示一个不存在的口令。
func readInitialPassword(keyDir string) string {
	data, err := os.ReadFile(initialPasswordPath(keyDir))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// errDataSourceUnavailable 是密码相关读操作失败时统一的回复。这些 handler 绝不能
// 把"读不到"当成"没有设置"：authInit 曾因此在数据库报错时放行，让未认证请求覆盖
// 掉已有的管理员密码。
const errDataSourceUnavailable = "数据源暂时不可用，请稍后重试"

// authClaims 在标准注册声明之外带一个 must_change 标记。
//
// 为什么放在 token 里而不是每次查库：强制改密要在每个 API 请求上生效，
// requireAuth 每请求都要判一次；带上标记就不用为每个请求多打一次数据库。
// 代价是改密后旧 token 仍带 must_change=true——改密接口会重新签发 token，
// 前端拿到新 token 后替换掉旧的。
type authClaims struct {
	MustChange bool `json:"must_change,omitempty"`
	jwt.RegisteredClaims
}

// validatePassword 返回空串表示通过，否则返回可直接展示给用户的中文原因。
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("密码长度至少 %d 位", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("密码长度不能超过 %d 字节", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key 已从 %s 迁移到 %s（移出可浏览工作区）", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	key, err := generateJWTKey()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] 新 JWT key 已写入 %s", path)
	return key, nil
}

// currentJWTKey returns the active signing key under a read lock.
func (s *Server) currentJWTKey() []byte {
	s.jwtKeyMu.RLock()
	defer s.jwtKeyMu.RUnlock()
	return s.jwtKey
}

// generateJWTKey 生成一把新的 32 字符随机签名密钥。
func generateJWTKey() ([]byte, error) {
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	return buf, nil
}

// randomToken 返回 n 字节密码学随机数的 hex 编码（2n 字符），用于 jti / setup token。
func randomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// parseUnix 解析 unix 秒字符串，失败返回 0 和 error。
func parseUnix(s string) (int64, error) {
	return strconv.ParseInt(strings.TrimSpace(s), 10, 64)
}

// setupTokenPath 返回一次性 setup token 的落盘路径（keyDir 下，与 jwt.key 同级）。
func (s *Server) setupTokenPath() string {
	return filepath.Join(s.keyDir, setupTokenFilename)
}

// ensureSetupToken 在「未初始化」期间确保存在一个一次性 setup token，返回它。
// 已存在则原样复用（幂等），不存在则生成并 0600 落盘。keyDir 不在可浏览工作区，
// 所以 token 不会通过文件管理器泄露；它只用于初始化期间的抢占防护。
func (s *Server) ensureSetupToken() (string, error) {
	path := s.setupTokenPath()
	if data, err := os.ReadFile(path); err == nil {
		if tok := strings.TrimSpace(string(data)); tok != "" {
			return tok, nil
		}
	}
	tok, err := randomToken(32)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(tok), 0o600); err != nil {
		return "", err
	}
	return tok, nil
}

// consumeSetupToken 校验并销毁一次性 setup token（成功后删除文件）。
// 用常量时间比较，避免时序侧信道泄露 token 前缀。
func (s *Server) consumeSetupToken(presented string) bool {
	path := s.setupTokenPath()
	stored, err := os.ReadFile(path)
	if err != nil || strings.TrimSpace(string(stored)) == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(presented), []byte(strings.TrimSpace(string(stored)))) != 1 {
		return false
	}
	_ = os.Remove(path)
	return true
}

// rotateJWTKey 轮换签名密钥并持久化，使所有旧 token 立即失效。
// 先原子落盘成功再换内存 key——否则一旦写盘失败而内存已换，进程重启后
// 旧 token 会随旧 key 一起“复活”。用临时文件 + rename 保证写入原子性。
func (s *Server) rotateJWTKey() error {
	newKey, err := generateJWTKey()
	if err != nil {
		return err
	}
	path := filepath.Join(s.keyDir, jwtKeyFilename)
	tmp, err := os.CreateTemp(s.keyDir, ".jwt.key-*")
	if err != nil {
		return fmt.Errorf("create temp jwt key: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod jwt key: %w", err)
	}
	if _, err := tmp.Write(newKey); err != nil {
		tmp.Close()
		return fmt.Errorf("write jwt key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close jwt key: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename jwt key: %w", err)
	}
	s.jwtKeyMu.Lock()
	s.jwtKey = newKey
	s.jwtKeyMu.Unlock()
	return nil
}

// signJWT issues a 7-day HS256 token for the given username.
// 每个 token 带一个随机 jti（RegisteredClaims.ID），供「吊销单个会话」精确失效。
func signJWT(key []byte, username string, mustChange bool) (string, error) {
	jti, err := randomToken(16)
	if err != nil {
		return "", fmt.Errorf("generate jti: %w", err)
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, authClaims{
		MustChange: mustChange,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			Subject:   username,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(key)
}

// verifyJWT returns the parsed claims when tokenStr is a valid, non-expired HS256 token.
// 除签名/过期外，还做会话吊销校验：iat 早于「吊销全部」哨兵，或 jti 命中「吊销单个」列表，
// 都视为无效。
func (s *Server) verifyJWT(tokenStr string, key []byte) (*authClaims, bool) {
	t, err := jwt.ParseWithClaims(tokenStr, &authClaims{}, func(t *jwt.Token) (any, error) {
		// 只接受 HS256：签发端固定 HS256，校验端若放行 HS384/HS512 等任意
		// HMAC 算法，等于给算法混淆留口子。
		if t.Method != jwt.SigningMethodHS256 {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return key, nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !t.Valid {
		return nil, false
	}
	claims, ok := t.Claims.(*authClaims)
	if !ok {
		return nil, false
	}
	revoked, err := s.isRevoked(claims)
	if err != nil {
		// 读吊销状态失败时 fail-closed：宁可让合法会话短暂失效，也不能让
		// 已被吊销（或被管理员重置口令）的会话在 DB 抖动窗口里复活。
		log.Printf("[auth] 会话吊销状态读取失败，拒绝本次认证: %v", err)
		return nil, false
	}
	if revoked {
		return nil, false
	}
	return claims, true
}

// isRevoked 判定 token 是否已被吊销：要么签发早于等于「吊销全部」哨兵，要么 jti 命中吊销列表。
// 读 settings 失败时返回 error，由 verifyJWT fail-closed——绝不静默放行。
func (s *Server) isRevoked(claims *authClaims) (bool, error) {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return false, nil // 无 DB 时退化为「不校验吊销」（测试/降级路径）
	}
	pg := s.m.PG()
	var revokeBefore int64
	if before, ok, err := pg.GetSetting(revokeBeforeKey); err != nil {
		return false, err
	} else if ok && before != "" {
		var perr error
		revokeBefore, perr = parseUnix(before)
		if perr != nil {
			return false, perr
		}
	}
	revokedJti, _, err := pg.GetSetting(revokedJtiKey)
	if err != nil {
		return false, err
	}
	return tokenRevoked(claims, revokeBefore, revokedJti), nil
}

// tokenRevoked 是吊销判定的纯函数：iat 早于等于「吊销全部」哨兵，或 jti 命中吊销列表，则吊销。
// 用 <= 而非 < 是为了覆盖"吊销全部"与 token 签发发生在同一秒的边界——
// iat 只有秒精度，严格小于会漏掉同秒内刚签发的 token（会话吊销形同虚设）。
// 抽成纯函数是为了无 PG 可测；isRevoked 只负责从 settings 读这两个值。
func tokenRevoked(claims *authClaims, revokeBefore int64, revokedJti string) bool {
	if revokeBefore > 0 && claims.IssuedAt != nil && claims.IssuedAt.Unix() <= revokeBefore {
		return true
	}
	if claims.ID != "" && revokedJti != "" {
		for _, j := range strings.Split(revokedJti, ",") {
			if strings.TrimSpace(j) == claims.ID {
				return true
			}
		}
	}
	return false
}

// extractToken reads the JWT from Authorization: Bearer header,
// rapier_token cookie, or ?token= query param (SSE/EventSource endpoints ONLY).
//
// ?token= 只允许出现在无法设置自定义头的 SSE 端点（EventSource 不能带 header）。
// 这里用【精确路径白名单】而非 "/events" / "/stream" 后缀模糊匹配：后者会让
// /api/governance/events 这类普通 JSON 接口也接受 URL token，而治理事件是敏感数据，
// JWT 一旦进代理访问日志/浏览器历史/Referer 就等于散播 7 天有效的管理员凭据。
var queryTokenEndpoints = map[string]bool{
	"/api/exploration/activity/stream": true,
	"/api/update/stream":               true,
	"/api/logs/stream":                 true,
	// /api/side-questions/{requestID}/events 是模板路径，单独按前缀判定。
}

func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("rapier_token"); err == nil && c.Value != "" {
		return c.Value
	}
	p := r.URL.Path
	if queryTokenEndpoints[p] || (strings.HasPrefix(p, "/api/side-questions/") && strings.HasSuffix(p, "/events")) {
		return r.URL.Query().Get("token")
	}
	return ""
}

// requireAuth wraps h with JWT validation.
// /api/auth/* and /api/health are exempt.
//
// 仍在用默认密码时（must_change），除"改密/改用户名/查身份"这几个接口外一律拦下
// 并回 428。前端据此强制跳转改密页；后端也拦，是为了让"绕过前端"这条路走不通——
// 只做前端强制跳转的话，直接打 API 就能在默认密码下把系统用起来。
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "未授权")
			return
		}
		claims, ok := s.verifyJWT(tok, s.currentJWTKey())
		if !ok {
			writeErr(w, 401, "token 无效或已过期")
			return
		}
		if claims.MustChange && !isCredentialPath(p) {
			writeJSON(w, 428, map[string]any{
				"error":       "仍在使用默认密码，请先修改密码",
				"must_change": true,
			})
			return
		}
		h.ServeHTTP(w, r)
	})
}

// isCredentialPath reports whether p is one of the endpoints the user must be
// able to reach while still on the default password.
func isCredentialPath(p string) bool {
	switch p {
	case "/api/auth/change-password", "/api/auth/me":
		return true
	}
	return false
}

// adminUsername returns the admin username.
//
// 用户名锁定为 rapier，不提供自定义入口：改用户名会让运维侧的账号认知、脚本
// 里的默认凭据、文档里的登录说明同时漂移，而这类漂移在单机部署里几乎不带来
// 任何收益。因此这里直接返回常量，不再读取数据库里的 auth.username——历史库
// 里残留的旧用户名不再影响登录（启动时 ensureDefaultAccount 会把它归一）。
func adminUsername(pg *db.DB) string {
	return DefaultUsername
}

// mustChangePassword reports whether the stored password is still the random
// factory-initial one generated on first boot (体检报告 P1-4).
func mustChangePassword(pg *db.DB, keyDir string) bool {
	initial := readInitialPassword(keyDir)
	if initial == "" {
		return false
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil || !ok || hash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(initial)) == nil
}

// ensureDefaultAccount 播种出厂凭据：数据库里还没有密码哈希时写入默认密码，
// 并把 auth.username 归一为固定用户名。
//
// 密码用 InsertSettingIfAbsent 而不是 SetSetting：这个键是"仅首次写入"的，
// 管理员改过密码之后重启服务不能被默认值覆盖回去。
//
// 用户名则相反——它已经锁定为常量，这里必须用 SetSetting 强制归一：老库里
// 可能存着改用户名时代留下的自定义值，留着会让"库里看到的"和"实际能登录的"
// 对不上，运维排查时必然踩坑。
func ensureDefaultAccount(pg *db.DB, keyDir string) error {
	if pg == nil {
		return nil
	}
	if _, ok, err := pg.GetSetting(authPassKey); err != nil {
		return fmt.Errorf("read %s: %w", authPassKey, err)
	} else if !ok {
		initial, err := loadOrCreateInitialPassword(keyDir)
		if err != nil {
			return fmt.Errorf("load initial password: %w", err)
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(initial), bcrypt.DefaultCost)
		if err != nil {
			return fmt.Errorf("hash initial password: %w", err)
		}
		if _, err := pg.InsertSettingIfAbsent(authPassKey, string(hash)); err != nil {
			return fmt.Errorf("seed %s: %w", authPassKey, err)
		}
		// 只提示已播种默认账号，绝不回显密码值（哪怕是硬编码的出厂默认值）。
		// 打印密码会建立“日志里出现明文口令”的错误范式，一旦被复用到用户自设
		// 的真实密码就会直接泄露；且该行的日志脱敏规则未必覆盖中文“密码”字段。
		log.Printf("[auth] 已写入出厂默认账号（用户名 %s），首次登录后请立即修改密码", DefaultUsername)
	}
	name, ok, err := pg.GetSetting(authUserKey)
	if err != nil {
		return fmt.Errorf("read %s: %w", authUserKey, err)
	}
	if !ok {
		if _, err := pg.InsertSettingIfAbsent(authUserKey, DefaultUsername); err != nil {
			return fmt.Errorf("seed %s: %w", authUserKey, err)
		}
	} else if name != DefaultUsername {
		if err := pg.SetSetting(authUserKey, DefaultUsername); err != nil {
			return fmt.Errorf("normalise %s: %w", authUserKey, err)
		}
		log.Printf("[auth] 用户名已锁定为 %s（旧的 %s 不再生效）", DefaultUsername, name)
	}
	return nil
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// 读失败必须回 503 而不是 initialized:false：前端在 initialized:false 时会把用户
// 送到 /setup 去设置密码（login/page.tsx），把数据库故障包装成 200 等于把用户往
// 覆盖已有密码的路上推。
//
// 同时回报当前用户名与"是否仍在用默认密码"，前端据此在登录框给出默认凭据提示，
// 并在登录后决定要不要强制跳改密页。
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	mustChange := false
	if hash != "" {
		mustChange = mustChangePassword(pg, s.keyDir)
	}
	resp := map[string]any{
		"initialized": hash != "",
		"username":    adminUsername(pg),
		"must_change": mustChange,
	}
	// 初始口令仅在 must_change 期间回给本机同源页面的管理员展示一次。
	// 不能无条件回显：该接口未认证，任何能访问端口的人（或 DNS rebinding 页面）
	// 都能读到它并直接登录、接管实例。改密后 must_change 变 false，字段消失。
	if mustChange && canRevealInitialPassword(r) {
		resp["initial_password"] = readInitialPassword(s.keyDir)
	}
	// 未初始化时确保存在一次性 setup token，并告知前端 authInit 必须带它。
	// 这堵住「公网部署后、管理员完成 /setup 前，未认证者抢注密码接管实例」的窗口。
	if hash == "" {
		if _, err := s.ensureSetupToken(); err != nil {
			writeErr(w, 500, "生成 setup token 失败")
			return
		}
		resp["setup_token_required"] = true
	}
	writeJSON(w, 200, resp)
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
// 保留这条接口是为了兼容"从零初始化"的部署方式：正常启动已经播种了默认密码，
// 所以这里通常会直接返回 403。
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "密码已设置")
		return
	}
	// 抢占防护（P5-4）：未初始化期间必须带一次性 setup token，否则任何人都能抢注。
	// token 由 ensureSetupToken 在 authStatus 报告未初始化时生成，成功后 consume 销毁。
	if !s.consumeSetupToken(r.Header.Get("X-Setup-Token")) {
		writeErr(w, 403, "缺少或无效的 setup token，请先从 /api/auth/status 获取初始化凭据")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "密码不能为空")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// 用 INSERT ... ON CONFLICT DO NOTHING 而不是 upsert：上面那次 GetSetting 只是
	// 快速失败路径，真正"仅首次可设"的保证落在主键约束上。bcrypt 要跑几十毫秒，
	// 这期间别的请求完全可能先把密码设好，而读检查本身也可能因故障而失效。
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "密码已设置")
		return
	}
	username := adminUsername(pg)
	tok, err := signJWT(s.currentJWTKey(), username, false)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok, "username": username})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if _, ok := s.verifyJWT(extractToken(r), s.currentJWTKey()); !ok {
		writeErr(w, 401, "未授权")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "新密码不能为空")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		writeErr(w, 401, "当前密码错误")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	// 轮换签名密钥，使所有旧 token（含攻击者可能已窃取的）立即失效。
	// 密钥轮换失败时密码已改但旧 token 仍有效——宁可返回错误让前端重试，
	// 也不要静默放行。用 500 提示用户重新登录。
	if err := s.rotateJWTKey(); err != nil {
		log.Printf("[auth] 改密后轮换 JWT key 失败: %v", err)
		writeErr(w, 500, "凭据已更新，但会话密钥轮换失败，请重启服务后重新登录")
		return
	}
	// 重新签发 token：旧 token 里 must_change=true，改完密码后前端仍拿着它，
	// 会继续被 428 拦住。
	username := adminUsername(pg)
	tok, err := signJWT(s.currentJWTKey(), username, false)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "token": tok, "username": username})
}

// POST /api/auth/change-username 已被移除：用户名锁定为 rapier（见 DefaultUsername）。
// 保留这段说明是为了让后来者知道这个接口为什么不见了，以及改动时该同步改哪里：
// 后端路由（server.go）、must_change 白名单（isCredentialPath）、前端 API 封装
// （web/src/lib/api.ts）、改密页与侧边栏对话框（两处 UI）、mock handler。

// GET /api/auth/me — returns the identity carried by the current token.
// 前端用它来展示"当前登录的是谁"，避免前端自己解 JWT（那是不可信的展示来源）。
func (s *Server) authMe(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	claims, ok := s.verifyJWT(extractToken(r), s.currentJWTKey())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	username := claims.Subject
	if username == "" {
		username = adminUsername(pg)
	}
	writeJSON(w, 200, map[string]any{
		"username":    username,
		"must_change": claims.MustChange,
	})
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	// 登录限流：按客户端 IP 计失败次数。命中阈值仍照常校验口令——
	// 撞库流量把管理员锁在门外是现成的 DoS；正确密码必须能解封自己（Pojun 0.4.96）。
	lip := clientIP(r)
	locked := s.loginLim.check(lip)
	if locked {
		s.loginLim.applyBackoff(lip)
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	stored := adminUsername(pg)
	if !strings.EqualFold(strings.TrimSpace(req.Username), stored) {
		s.loginLim.recordFailure(lip)
		writeErr(w, lockedStatus(locked), "用户名或密码错误")
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		s.loginLim.recordFailure(lip)
		writeErr(w, lockedStatus(locked), "用户名或密码错误")
		return
	}
	// 登录成功：清零该来源的失败计数（锁定中的正确口令也能自行解封）。
	s.loginLim.clear(lip)
	mustChange := mustChangePassword(pg, s.keyDir)
	tok, err := signJWT(s.currentJWTKey(), stored, mustChange)
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok, "username": stored, "must_change": mustChange})
}

// POST /api/auth/sessions/revoke — 吊销会话（P5-4）。
// scope=all：设哨兵时间戳，iat 早于它的所有 token 立即失效（不轮换密钥，重新登录即可）。
// scope=current：把当前 token 的 jti 加进吊销列表，精确失效这一个会话。
// scope=specific：按 body.jti 吊销指定会话。
// 本接口在 /api/auth/* 下（requireAuth 豁免），因此这里必须自校验 token，且
// 吊销「全部」时也要求调用者持有有效 token——否则未认证者也能踢掉管理员会话。
func (s *Server) authRevokeSession(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	claims, ok := s.verifyJWT(extractToken(r), s.currentJWTKey())
	if !ok {
		writeErr(w, 401, "未授权")
		return
	}
	scope := r.URL.Query().Get("scope")
	switch scope {
	case "all":
		if err := pg.SetSetting(revokeBeforeKey, strconv.FormatInt(time.Now().Unix(), 10)); err != nil {
			writeErr(w, 500, "吊销失败: "+err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "revoked": "all"})
	case "current":
		if claims.ID == "" {
			writeErr(w, 400, "当前 token 无 jti")
			return
		}
		if err := s.revokeJti(pg, claims.ID); err != nil {
			writeErr(w, 500, "吊销失败: "+err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "revoked": "current", "jti": claims.ID})
	case "specific":
		var req struct {
			Jti string `json:"jti"`
		}
		if err := decode(r, &req); err != nil || req.Jti == "" {
			writeErr(w, 400, "缺少 jti")
			return
		}
		if err := s.revokeJti(pg, req.Jti); err != nil {
			writeErr(w, 500, "吊销失败: "+err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "revoked": "specific", "jti": req.Jti})
	default:
		writeErr(w, 400, "scope 必须是 all/current/specific 之一")
	}
}

// revokeJti 把单个 jti 追加进吊销列表（去重、裁剪防无限膨胀）。
func (s *Server) revokeJti(pg *db.DB, jti string) error {
	existing := ""
	if v, ok, err := pg.GetSetting(revokedJtiKey); err == nil && ok {
		existing = v
	}
	// 保持追加顺序：新吊销的 jti 永远在末尾，超限时从头部丢弃最旧的。
	// 早期实现用 map 去重后再截断，Go 的 map 遍历顺序是随机的，可能恰好把
	// 刚吊销的 jti 丢掉、留下早已过期的旧项——吊销命令看似成功实际无效。
	seen := map[string]bool{}
	keys := make([]string, 0, 256)
	for _, j := range strings.Split(existing, ",") {
		if j = strings.TrimSpace(j); j != "" && !seen[j] {
			seen[j] = true
			keys = append(keys, j)
		}
	}
	if !seen[jti] {
		keys = append(keys, jti)
	}
	if len(keys) > 256 {
		keys = append([]string(nil), keys[len(keys)-256:]...)
	}
	return pg.SetSetting(revokedJtiKey, strings.Join(keys, ","))
}
