// Package internal/c2 是 C2 子域的协议层：消息结构、加密信封、jitter。
//
// 设计纪律（继承 greenfield §1.2 的 domain/ports 分层）：
//   - 这一层是纯函数 + 标准库，无 PG、无 HTTP server、无 exec——可表驱动单测；
//   - 加密是 AES-256-GCM，密钥由 listener 的 32 字节 key 派生，nonce 随机 12 字节；
//   - 每条消息带 beacon token（非 JWT）与单调递增的 seq，防重放；
//   - jitter 只算 sleep 时长，真正的 sleep/exec 在 implant 侧，平台侧不执行。
//
// 注意：这是平台自建的 listener/implant/beacon 链路（与旧「只做 adapter 收证」口径不同，
// 按操作者明确要求推翻）。隔离靶场/授权环境内使用。
package c2

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"
)

const (
	MsgCheckin   = "checkin"
	MsgHeartbeat = "heartbeat"
	MsgTask      = "task"
	MsgResult    = "result"
	MsgAck       = "ack"
)

// Envelope 是加密前的明文消息。Seq 单调递增，Timestamp 为 unix 秒（防重放窗口用）。
type Envelope struct {
	V         int             `json:"v"`          // 协议版本，恒 1
	Type      string          `json:"type"`       // checkin/heartbeat/task/result/ack
	BeaconID  string          `json:"beacon_id"`  // beacon 唯一 id（注册时分配）
	Token     string          `json:"token"`      // beacon token（非 JWT）
	Seq       int64           `json:"seq"`        // 单调递增
	Timestamp int64           `json:"ts"`         // unix 秒
	Payload   json.RawMessage `json:"payload"`    // 具体消息体
}

// CheckinPayload 是 implant 首次注册/心跳时上报的主机画像。
type CheckinPayload struct {
	Hostname   string `json:"hostname"`
	Username   string `json:"username"`
	Privilege  string `json:"privilege"` // user/root/system
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	PID        int    `json:"pid"`
	ExternalIP string `json:"external_ip,omitempty"`
	Tags       string `json:"tags,omitempty"`
}

// TaskPayload 是下发给 implant 的任务。Cmd 由操作者/agent 下发，implant 端执行。
type TaskPayload struct {
	TaskID  int64  `json:"task_id"`
	Cmd     string `json:"cmd"`     // shell 命令
	Shell   string `json:"shell"`   // /bin/sh 或 cmd.exe，空=默认
	Timeout int    `json:"timeout"` // 秒，0=默认 120
}

// ResultPayload 是 implant 回传的执行结果。OutputSha256 由 implant 端算，平台复核。
type ResultPayload struct {
	TaskID       int64  `json:"task_id"`
	ExitCode     int    `json:"exit_code"`
	Output       string `json:"output"`
	OutputSha256 string `json:"output_sha256"`
	DurationMs   int64  `json:"duration_ms"`
}

// Profile 是心跳形状参数（下发给 implant，平台只存不执行）。
type Profile struct {
	JitterMinMs int `json:"jitter_min_ms"`
	JitterMaxMs int `json:"jitter_max_ms"`
	SleepMs     int `json:"sleep_ms"` // 基础心跳间隔
}

// NextSleep 在 [min,max] 内均匀取一个抖动后的 sleep 时长（毫秒）。
// 用 crypto/rand 而非 math/rand——避免可预测的 beacon 节奏成为指纹。
func (p Profile) NextSleep() int {
	min, max := p.JitterMinMs, p.JitterMaxMs
	if max < min {
		min, max = max, min
	}
	if max <= 0 {
		return p.SleepMs
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max-min+1)))
	if err != nil {
		return p.SleepMs
	}
	return min + int(n.Int64())
}

// Seal 把 Envelope 序列化并用 AES-256-GCM 加密，返回 nonce||ciphertext。
func Seal(key []byte, e Envelope) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("bad key: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

// Open 解密并校验信封。key 长度必须 16/24/32。
func Open(key, data []byte) (Envelope, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return Envelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, err
	}
	if len(data) < gcm.NonceSize() {
		return Envelope{}, errors.New("ciphertext too short")
	}
	nonce, ct := data[:gcm.NonceSize()], data[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return Envelope{}, err
	}
	var e Envelope
	if err := json.Unmarshal(plain, &e); err != nil {
		return Envelope{}, err
	}
	if e.V != 1 || e.Type == "" {
		return Envelope{}, errors.New("invalid envelope")
	}
	return e, nil
}

// ValidateSeq 校验 seq 是否严格大于 lastSeq（防重放）。token 校验由调用方做。
func ValidateSeq(lastSeq, seq int64, now, ts int64) error {
	if seq <= lastSeq {
		return errors.New("replayed seq")
	}
	// 允许 ±300 秒时钟偏移；超出即拒。
	d := now - ts
	if d < -300 || d > 300 {
		return errors.New("timestamp out of window")
	}
	return nil
}

// DeriveKey 从一个 32 字节主密钥 + 字符串 salt 派生 listener/implant 用的独立 key
// （避免不同 listener 共用同一密钥）。用 AES 对固定块加密做 KDF（无外部依赖）。
func DeriveKey(master []byte, salt string) ([]byte, error) {
	if len(master) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(master))
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		return nil, err
	}
	in := make([]byte, 32)
	copy(in, salt)
	out := make([]byte, 32)
	block.Encrypt(out, in)
	block.Encrypt(out[16:], out[:16]) // 第二块混第一次输出
	return out, nil
}

// NowUnix 便于测试注入时间。
var NowUnix = func() int64 { return time.Now().Unix() }
