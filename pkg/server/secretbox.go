package server

// 凭证加密：SRC 平台的登录态 / API token 绝不明文落库。
//
// 设计沿用项目既有的"密钥落盘"范式（见 auth.go 的 loadOrCreateJWTKey）：
//   - 主密钥保存在 keyDir/rapier_secret.key（0600，移出可浏览的工作区）；
//   - 加密用 AES-256-GCM，随机 nonce 前置，密文 base64；带 "enc:v1:" 前缀；
//   - 解封时无前缀的旧值原样返回（兼容历史上可能已有的明文，便于平滑迁移）。
//
// 主密钥只用于对称加解密平台凭证，不参与 JWT 或口令哈希，职责单一。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const secretKeyFilename = "rapier_secret.key"
const sealedPrefix = "enc:v1:"

// loadOrCreateSecretKey 读取或生成 32 字节主密钥（AES-256）。与 JWT 密钥一样
// 落在 keyDir，权限 0600；缺失时随机生成并写入。
func loadOrCreateSecretKey(keyDir string) ([]byte, error) {
	path := filepath.Join(keyDir, secretKeyFilename)
	if data, err := os.ReadFile(path); err == nil {
		raw, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
		if derr == nil && len(raw) == 32 {
			return raw, nil
		}
		// 内容损坏：不静默覆盖（会导致已加密凭证永久不可解），明确报错。
		return nil, fmt.Errorf("secret key %s 损坏（期望 32 字节 base64）", path)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("生成 secret key: %w", err)
	}
	enc := base64.StdEncoding.EncodeToString(raw)
	if err := os.WriteFile(path, []byte(enc), 0o600); err != nil {
		return nil, fmt.Errorf("写入 secret key: %w", err)
	}
	return raw, nil
}

// sealString 用 AES-256-GCM 加密明文，返回带 "enc:v1:" 前缀的密文串。
// 空串原样返回（空凭证不加密，避免生成无意义密文）。
func sealString(key []byte, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return sealedPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// openString 解密 sealString 的产物。没有 "enc:v1:" 前缀时原样返回（明文兼容）。
func openString(key []byte, sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	if !strings.HasPrefix(sealed, sealedPrefix) {
		return sealed, nil // 历史明文或外部注入值，原样返回
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sealed, sealedPrefix))
	if err != nil {
		return "", fmt.Errorf("凭证密文 base64 无效: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("凭证密文长度不足")
	}
	nonce, ciphertext := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("凭证解密失败（密钥不匹配或密文损坏）: %w", err)
	}
	return string(plain), nil
}
