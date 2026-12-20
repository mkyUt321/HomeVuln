package feed

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"homevuln/internal/dataset"
)

type site struct {
	files  map[string][]byte
	status int
	delay  time.Duration
	cut    string // このファイルは途中で切る
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	time.Sleep(s.delay)
	if s.status != 0 {
		w.WriteHeader(s.status)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/v1/")
	b, ok := s.files[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if s.cut == name {
		b = b[:len(b)/2]
	}
	w.Write(b)
}

func gz(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	w.Write(b)
	w.Close()
	return out.Bytes()
}

// publish は署名付きのサイトを作る。edit で manifest を書き換えられる。
func publish(t *testing.T, key ed25519.PrivateKey, edit func(*dataset.Manifest)) *site {
	t.Helper()
	core := &dataset.Core{CVEs: []dataset.CVE{{ID: "CVE-2025-1"}}}
	var raw bytes.Buffer
	if err := core.Encode(&raw); err != nil {
		t.Fatal(err)
	}
	data := gz(raw.Bytes())
	m := &dataset.Manifest{Schema: dataset.Schema, MinClient: "1.0.0", CheckedAt: time.Now(),
		Core: dataset.FileRef{Name: "core-x.gz", SHA256: dataset.SHA256Hex(data), Size: int64(len(data)), USize: int64(raw.Len())}}
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(m)
	return &site{files: map[string][]byte{"manifest.json": b, "manifest.sig": dataset.Sign(b, key), "core-x.gz": data}}
}

func fetch(s *site, pub ed25519.PublicKey, timeout time.Duration) error {
	srv := httptest.NewServer(s)
	defer srv.Close()
	c := New(srv.URL+"/", []ed25519.PublicKey{pub}, "1.0.0")
	c.AllowHTTP = true
	if timeout > 0 {
		c.HTTP.Timeout = timeout
	}
	m, err := c.Manifest(context.Background())
	if err != nil {
		return err
	}
	_, err = c.Core(context.Background(), m)
	return err
}

func TestFetch(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	_, otherKey, _ := ed25519.GenerateKey(nil)
	if err := fetch(publish(t, key, nil), pub, 0); err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(s *site)) *site {
		s := publish(t, key, nil)
		f(s)
		return s
	}
	edit := func(f func(*dataset.Manifest)) *site { return publish(t, key, f) }
	cases := map[string]*site{
		"署名が別の鍵":   publish(t, otherKey, nil),
		"改ざん":      mutate(func(s *site) { s.files["manifest.json"] = append(s.files["manifest.json"], ' ') }),
		"署名がない":    mutate(func(s *site) { delete(s.files, "manifest.sig") }),
		"本体がない":    mutate(func(s *site) { delete(s.files, "core-x.gz") }),
		"本体が壊れている": mutate(func(s *site) { s.files["core-x.gz"][12] ^= 1 }),
		"途中で切断":    mutate(func(s *site) { s.cut = "core-x.gz" }),
		"404":      mutate(func(s *site) { s.status = 404 }),
		"503":      mutate(func(s *site) { s.status = 503 }),
		"形式の版が違う":  edit(func(m *dataset.Manifest) { m.Schema = 99 }),
		"exeが古い":   edit(func(m *dataset.Manifest) { m.MinClient = "9.0.0" }),
		"大きすぎる":    edit(func(m *dataset.Manifest) { m.Core.Size = maxCoreSize + 1 }),
		"展開後が違う":   edit(func(m *dataset.Manifest) { m.Core.USize-- }),
		"ファイル名が不正": edit(func(m *dataset.Manifest) { m.Core.Name = "../core-x.gz" }),
	}
	for name, s := range cases {
		if err := fetch(s, pub, 0); err == nil {
			t.Errorf("%s を受け付けた", name)
		}
	}
	if err := fetch(mutate(func(s *site) { s.delay = 200 * time.Millisecond }), pub, 50*time.Millisecond); err == nil {
		t.Error("タイムアウトしなかった")
	}
}

func TestHTTPSRequired(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	c := New("http://example.invalid/", []ed25519.PublicKey{pub}, "1.0.0")
	if _, err := c.Manifest(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatal(err)
	}
}

func TestFreshness(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	m := func(checked, source int) *dataset.Manifest {
		at := now.AddDate(0, 0, -checked)
		return &dataset.Manifest{CheckedAt: at, Sources: []dataset.Source{{Name: "NVD", Updated: at.AddDate(0, 0, -source)}}}
	}
	for _, c := range []struct {
		checked, source int
		level           Level
		messages        int
	}{{1, 0, Fresh, 0}, {4, 0, Caution, 1}, {20, 0, Stale, 1}, {0, 8, Fresh, 1}} {
		got := CheckFreshness(m(c.checked, c.source), now)
		if got.Level != c.level || len(got.Messages) != c.messages {
			t.Errorf("%+v → %+v", c, got)
		}
	}
}
