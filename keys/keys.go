// Package keys は配布データの署名を確認する公開鍵を埋め込む。
// このフォルダの *.pub がすべて信頼される（鍵の交換時は新旧を並べて置く）。
package keys

import (
	"crypto/ed25519"
	"embed"
	"fmt"
	"io/fs"
	"strings"

	"homevuln/internal/dataset"
)

//go:embed *
var files embed.FS

// Public は埋め込まれた公開鍵を返す。
func Public() ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		b, err := files.ReadFile(e.Name())
		if err != nil {
			return nil, err
		}
		k, err := dataset.ParsePublicKey(string(b))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		out = append(out, k)
	}
	return out, nil
}
