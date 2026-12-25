package forward

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestAdminPasswordHashAndVerify(t *testing.T) {
	encoded, err := HashAdminPassword("secret-123")
	if err != nil {
		t.Fatalf("HashAdminPassword() error = %v", err)
	}
	if !strings.HasPrefix(encoded, "pbkdf2-sha256$") {
		t.Fatalf("encoded = %q", encoded)
	}
	if !IsValidAdminPasswordHash(encoded) {
		t.Fatalf("IsValidAdminPasswordHash(%q) = false", encoded)
	}
	if !VerifyAdminPassword("secret-123", encoded) {
		t.Fatal("正确密码校验失败")
	}
	if VerifyAdminPassword("wrong-password", encoded) {
		t.Fatal("错误密码不应通过校验")
	}
}

func TestDefaultAdminPasswordHash(t *testing.T) {
	if got := ResolveAdminPasswordHash(""); got != defaultAdminPasswordHash {
		t.Fatalf("ResolveAdminPasswordHash(\"\") = %q", got)
	}
	if !IsValidAdminPasswordHash(defaultAdminPasswordHash) {
		t.Fatal("默认管理密码哈希格式无效")
	}
	if !VerifyAdminPassword("abcd.1234", defaultAdminPasswordHash) {
		t.Fatal("默认管理密码校验失败")
	}
}

func TestAdminPasswordRejectsInvalidInput(t *testing.T) {
	if _, err := HashAdminPassword("short"); err == nil {
		t.Fatal("短密码应被拒绝")
	}
	for _, encoded := range []string{
		"",
		"plain-text",
		"pbkdf2-sha256$1000$bad$bad",
		"pbkdf2-sha256$120000$c2FsdA$aw",
	} {
		if IsValidAdminPasswordHash(encoded) {
			t.Fatalf("IsValidAdminPasswordHash(%q) = true", encoded)
		}
		if VerifyAdminPassword("secret-123", encoded) {
			t.Fatalf("无效哈希 %q 不应通过", encoded)
		}
	}
}

func TestPBKDF2SHA256KnownVectors(t *testing.T) {
	tests := []struct {
		iterations int
		want       string
	}{
		{iterations: 1, want: "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"},
		{iterations: 2, want: "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"},
	}
	for _, test := range tests {
		got := hex.EncodeToString(pbkdf2SHA256([]byte("password"), []byte("salt"), test.iterations, 32))
		if got != test.want {
			t.Fatalf("iterations=%d got=%s want=%s", test.iterations, got, test.want)
		}
	}
}
