package forward

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	adminPasswordMinLength  = 8
	adminPasswordMaxBytes   = 256
	adminPasswordIterations = 120000
	adminPasswordSaltBytes  = 16
	adminPasswordKeyBytes   = 32

	// defaultAdminPasswordHash 是默认密码 abcd.1234 的 PBKDF2 哈希。
	defaultAdminPasswordHash = "pbkdf2-sha256$120000$bmV0ZWRnZW1hbmFnZXIhIQ$bNsjt1d2akxdHLTComgGATRajwRHSNifIlY0upK5rCM"
)

// ResolveAdminPasswordHash 在配置未设置密码时返回强制默认密码的哈希。
func ResolveAdminPasswordHash(encoded string) string {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return defaultAdminPasswordHash
	}
	return encoded
}

// HashAdminPassword 生成用于配置持久化的加盐 PBKDF2-SHA256 密码哈希。
func HashAdminPassword(password string) (string, error) {
	if len([]rune(password)) < adminPasswordMinLength {
		return "", fmt.Errorf("访问密码至少需要 %d 位", adminPasswordMinLength)
	}
	if len(password) > adminPasswordMaxBytes {
		return "", errors.New("访问密码过长")
	}

	salt := make([]byte, adminPasswordSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("生成密码盐失败: %w", err)
	}
	key := pbkdf2SHA256([]byte(password), salt, adminPasswordIterations, adminPasswordKeyBytes)
	return fmt.Sprintf(
		"pbkdf2-sha256$%d$%s$%s",
		adminPasswordIterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyAdminPassword 校验明文密码与配置中的密码哈希是否匹配。
func VerifyAdminPassword(password, encoded string) bool {
	iterations, salt, expected, ok := parseAdminPasswordHash(encoded)
	if !ok {
		return false
	}
	actual := pbkdf2SHA256([]byte(password), salt, iterations, len(expected))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// IsValidAdminPasswordHash 检查配置中的密码哈希格式是否有效。
func IsValidAdminPasswordHash(encoded string) bool {
	_, _, _, ok := parseAdminPasswordHash(encoded)
	return ok
}

func parseAdminPasswordHash(encoded string) (int, []byte, []byte, bool) {
	parts := strings.Split(strings.TrimSpace(encoded), "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return 0, nil, nil, false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < 10000 || iterations > 1000000 {
		return 0, nil, nil, false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) != adminPasswordSaltBytes {
		return 0, nil, nil, false
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(key) != adminPasswordKeyBytes {
		return 0, nil, nil, false
	}
	return iterations, salt, key, true
}

func pbkdf2SHA256(password, salt []byte, iterations, keyLength int) []byte {
	mac := hmac.New(sha256.New, password)
	output := make([]byte, 0, keyLength)
	var block [4]byte
	for blockIndex := uint32(1); len(output) < keyLength; blockIndex++ {
		mac.Reset()
		mac.Write(salt)
		block[0] = byte(blockIndex >> 24)
		block[1] = byte(blockIndex >> 16)
		block[2] = byte(blockIndex >> 8)
		block[3] = byte(blockIndex)
		mac.Write(block[:])
		u := mac.Sum(nil)
		accumulator := append([]byte(nil), u...)
		for round := 1; round < iterations; round++ {
			mac.Reset()
			mac.Write(u)
			u = mac.Sum(nil)
			for index := range accumulator {
				accumulator[index] ^= u[index]
			}
		}
		output = append(output, accumulator...)
	}
	return output[:keyLength]
}
