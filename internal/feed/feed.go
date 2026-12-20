// Package feed は公開されている脆弱性データを取得し、署名とハッシュを確認してから使う。
// 取得したものはメモリ上だけで扱い、ディスクには保存しない。
package feed

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"homevuln/internal/dataset"
)

// 受け取るサイズの上限。
const (
	maxManifest  = 1 << 20
	maxCoreSize  = 64 << 20
	maxCoreUSize = 256 << 20
	maxTextSize  = 128 << 20
	maxTextUSize = 384 << 20
)

// Client は取得の設定。
type Client struct {
	BaseURL   string // 公開サイトのURL（"…/" まで）
	Keys      []ed25519.PublicKey
	Version   string // この exe の版
	HTTP      *http.Client
	AllowHTTP bool // 開発用ビルドだけで使う
}

// New は本番用の設定を返す。
func New(baseURL string, keys []ed25519.PublicKey, version string) *Client {
	c := &Client{BaseURL: baseURL, Keys: keys, Version: version}
	c.HTTP = &http.Client{
		Timeout: 3 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !c.AllowHTTP && req.URL.Scheme != "https" {
				return errors.New("HTTPSでない転送先です")
			}
			if len(via) >= 5 {
				return errors.New("転送が多すぎます")
			}
			return nil
		},
	}
	return c
}

func (c *Client) get(ctx context.Context, name string, limit int64) ([]byte, error) {
	u, err := url.Parse(strings.TrimRight(c.BaseURL, "/") + fmt.Sprintf("/v%d/%s", dataset.Schema, name))
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && !(c.AllowHTTP && u.Scheme == "http") {
		return nil, errors.New("取得先がHTTPSではありません")
	}
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "HomeVuln/"+c.Version)
		req.Header.Set("Cache-Control", "no-cache")
		resp, err := c.HTTP.Do(req)
		if err != nil {
			last = err
			continue
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		resp.Body.Close()
		switch {
		case resp.StatusCode != http.StatusOK:
			last = fmt.Errorf("HTTP %d", resp.StatusCode)
			if resp.StatusCode < 500 {
				return nil, fmt.Errorf("%s を取得できません: %w", name, last)
			}
		case err != nil:
			last = err
		case int64(len(b)) > limit:
			return nil, fmt.Errorf("%s が大きすぎます", name)
		default:
			return b, nil
		}
	}
	return nil, fmt.Errorf("%s を取得できません: %w", name, last)
}

// Manifest は manifest を取得し、署名を確認して返す。
func (c *Client) Manifest(ctx context.Context) (*dataset.Manifest, error) {
	if len(c.Keys) == 0 {
		return nil, errors.New("このビルドには署名の公開鍵が含まれていません")
	}
	raw, err := c.get(ctx, "manifest.json", maxManifest)
	if err != nil {
		return nil, err
	}
	sig, err := c.get(ctx, "manifest.sig", 4096)
	if err != nil {
		return nil, err
	}
	if err := dataset.Verify(raw, sig, c.Keys); err != nil {
		return nil, fmt.Errorf("データの%w（改ざん、または鍵の更新の可能性があります）", err)
	}
	var m dataset.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("manifest を読めません: %w", err)
	}
	if m.Schema != dataset.Schema {
		return nil, fmt.Errorf("データの形式(v%d)に対応していません。新しい HomeVuln を入手してください", m.Schema)
	}
	if older(c.Version, m.MinClient) {
		return nil, fmt.Errorf("このデータには HomeVuln %s 以上が必要です。新しい版を入手してください", m.MinClient)
	}
	return &m, nil
}

func (c *Client) file(ctx context.Context, ref dataset.FileRef, maxSize, maxUSize int64) ([]byte, error) {
	if ref.Name == "" || ref.Name != path.Base(ref.Name) || strings.ContainsAny(ref.Name, `\?#%:`) {
		return nil, errors.New("manifest のファイル名が不正です")
	}
	if ref.Size <= 0 || ref.Size > maxSize || ref.USize <= 0 || ref.USize > maxUSize {
		return nil, fmt.Errorf("%s のサイズが上限を超えています", ref.Name)
	}
	b, err := c.get(ctx, ref.Name, ref.Size)
	if err != nil {
		return nil, err
	}
	if int64(len(b)) != ref.Size || dataset.SHA256Hex(b) != ref.SHA256 {
		return nil, fmt.Errorf("%s が壊れています（ハッシュが一致しません）", ref.Name)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("%s を展開できません: %w", ref.Name, err)
	}
	out := bytes.NewBuffer(make([]byte, 0, ref.USize+bytes.MinRead))
	if _, err := out.ReadFrom(io.LimitReader(zr, ref.USize+1)); err != nil {
		return nil, fmt.Errorf("%s を展開できません: %w", ref.Name, err)
	}
	if int64(out.Len()) != ref.USize {
		return nil, fmt.Errorf("%s の展開後のサイズが一致しません", ref.Name)
	}
	return out.Bytes(), nil
}

// Core は照合データを取得する。
func (c *Client) Core(ctx context.Context, m *dataset.Manifest) (*dataset.Core, error) {
	b, err := c.file(ctx, m.Core, maxCoreSize, maxCoreUSize)
	if err != nil {
		return nil, err
	}
	return dataset.DecodeCore(b)
}

// Text は根拠文のデータを取得する（LLMを使うときだけ）。
func (c *Client) Text(ctx context.Context, m *dataset.Manifest) ([]byte, error) {
	return c.file(ctx, m.Text, maxTextSize, maxTextUSize)
}

// older は版 a が b より古いかを調べる（"1.2.3" の形）。
func older(a, b string) bool {
	var x, y [3]int
	fmt.Sscanf(a, "%d.%d.%d", &x[0], &x[1], &x[2])
	fmt.Sscanf(b, "%d.%d.%d", &y[0], &y[1], &y[2])
	return slices.Compare(x[:], y[:]) < 0
}
