// Package build はデータ源の取得、解析、配布ファイルの作成、品質ゲートを行う。
package build

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const userAgent = "HomeVuln-data-builder/1.0"

// ErrNotFound は取得先が 404 を返したことを表す。
var ErrNotFound = errors.New("not found")

// Fetcher はHTTPの取得。失敗は数回やり直す。
type Fetcher struct {
	Client *http.Client
	Wait   time.Duration // 再試行の待ち時間の基準
	Log    func(string, ...any)
}

// NewFetcher は既定の設定を返す。
func NewFetcher(log func(string, ...any)) *Fetcher {
	return &Fetcher{Client: &http.Client{Timeout: 20 * time.Minute}, Wait: 5 * time.Second, Log: log}
}

func (f *Fetcher) do(ctx context.Context, method, url string, handle func(*http.Response) error) error {
	var last error
	for i := 0; i < 4; i++ {
		if i > 0 {
			f.Log("再試行 %d: %s (%v)", i, url, last)
			time.Sleep(f.Wait * time.Duration(i))
		}
		req, err := http.NewRequestWithContext(ctx, method, url, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", userAgent)
		resp, err := f.Client.Do(req)
		if err != nil {
			last = err
			continue
		}
		switch {
		case resp.StatusCode == http.StatusNotFound:
			resp.Body.Close()
			return fmt.Errorf("%s: %w", url, ErrNotFound)
		case resp.StatusCode != http.StatusOK:
			resp.Body.Close()
			last = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		err = handle(resp)
		resp.Body.Close()
		if err == nil {
			return nil
		}
		last = err
	}
	return fmt.Errorf("取得に失敗しました: %s: %w", url, last)
}

// Bytes は小さいファイルを読み込む。
func (f *Fetcher) Bytes(ctx context.Context, url string, limit int64) ([]byte, error) {
	var out []byte
	err := f.do(ctx, http.MethodGet, url, func(r *http.Response) error {
		b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err == nil && int64(len(b)) > limit {
			err = fmt.Errorf("サイズが上限(%d)を超えています", limit)
		}
		out = b
		return err
	})
	return out, err
}

// LastModified は Last-Modified ヘッダを返す。
func (f *Fetcher) LastModified(ctx context.Context, url string) (string, error) {
	var lm string
	err := f.do(ctx, http.MethodHead, url, func(r *http.Response) error {
		lm = r.Header.Get("Last-Modified")
		return nil
	})
	return lm, err
}

// File は url を path に保存する。check が失敗した場合は保存せずにやり直す。
func (f *Fetcher) File(ctx context.Context, url, path string, check func(tmp string) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".part"
	defer os.Remove(tmp)
	err := f.do(ctx, http.MethodGet, url, func(r *http.Response) error {
		out, err := os.Create(tmp)
		if err != nil {
			return err
		}
		defer out.Close()
		if _, err := io.Copy(out, r.Body); err != nil {
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
		if check != nil {
			return check(tmp)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// gzipSHA256 は gzip ファイルを展開した内容の sha256。
func gzipSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReaderSize(f, 1<<20))
	if err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.Copy(h, zr); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// parseMeta は NVD の .meta（key:value の行）を読む。
func parseMeta(b []byte) (sha string, modified time.Time, err error) {
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch k {
		case "sha256":
			sha = strings.ToLower(v)
		case "lastModifiedDate":
			modified, err = time.Parse(time.RFC3339, v)
		}
	}
	if len(sha) != 64 {
		err = errors.New(".meta に sha256 がありません")
	}
	return sha, modified, err
}
