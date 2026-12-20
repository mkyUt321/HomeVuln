package dataset

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// 鍵の形式: 秘密鍵は32バイトのseed、公開鍵は32バイトを、それぞれbase64の1行にする。

// NewKey は鍵の組を作り、(秘密鍵, 公開鍵) を文字列で返す。
func NewKey() (string, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv.Seed()), base64.StdEncoding.EncodeToString(pub), nil
}

// ParsePrivateKey は秘密鍵の文字列を読む。
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("秘密鍵の形式が不正です")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// ParsePublicKey は公開鍵の文字列を読む。
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("公開鍵の形式が不正です")
	}
	return ed25519.PublicKey(b), nil
}

// Sign は manifest の署名（base64の1行）を作る。
func Sign(manifest []byte, key ed25519.PrivateKey) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, manifest)) + "\n")
}

// Verify は、信頼する公開鍵のどれかで署名が確認できれば nil を返す。
func Verify(manifest, sig []byte, keys []ed25519.PublicKey) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err == nil && len(raw) == ed25519.SignatureSize {
		for _, k := range keys {
			if ed25519.Verify(k, manifest, raw) {
				return nil
			}
		}
	}
	return errors.New("署名を確認できません")
}

// SHA256Hex は16進のsha256。
func SHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
