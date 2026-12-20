package build

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homevuln/internal/dataset"
)

// fakeSources はデータ源と公開中サイトをまねるサーバー。
type fakeSources struct {
	nvd     []byte // 展開後の年次フィード
	badSHA  bool
	kevVer  string
	jvnDown bool
	site    string // 公開中サイトのフォルダ
}

func (s *fakeSources) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch p := r.URL.Path; {
	case strings.HasPrefix(p, "/site/"):
		http.StripPrefix("/site/", http.FileServer(http.Dir(s.site))).ServeHTTP(w, r)
	case strings.HasSuffix(p, ".meta"):
		sum := sha256.Sum256(s.nvd)
		h := strings.ToUpper(hex.EncodeToString(sum[:]))
		if s.badSHA {
			h = strings.Repeat("0", 64)
		}
		fmt.Fprintf(w, "lastModifiedDate:2026-12-10T03:00:00-05:00\r\nsha256:%s\r\n", h)
	case strings.HasSuffix(p, ".json.gz"):
		zw := gzip.NewWriter(w)
		zw.Write(s.nvd)
		zw.Close()
	case p == "/kev":
		fmt.Fprintf(w, `{"catalogVersion":%q,"dateReleased":"2026-12-15T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2026-1"}]}`, s.kevVer)
	case strings.HasSuffix(p, ".rdf"):
		if s.jvnDown {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Last-Modified", "Thu, 10 Dec 2026 00:00:00 GMT")
		io.WriteString(w, rdf)
	default:
		http.NotFound(w, r)
	}
}

func TestPublish(t *testing.T) {
	cfg := `[{"nodes":[{"operator":"OR","cpeMatch":[` +
		cpeMatch(true, "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", `,"versionEndExcluding":"100.0"`) + `]}]}]`
	src := &fakeSources{nvd: []byte(feed(cveJSON("CVE-2026-1", cfg))), kevVer: "1", site: t.TempDir()}
	srv := httptest.NewServer(src)
	defer srv.Close()

	priv, pub, _ := dataset.NewKey()
	key, _ := dataset.ParsePrivateKey(priv)
	pubKey, _ := dataset.ParsePublicKey(pub)
	f := NewFetcher(t.Logf)
	f.Wait = 0
	opts := func(out string) Options {
		return Options{Out: out, Work: t.TempDir(), Keys: []ed25519.PublicKey{pubKey},
			Sources:  Sources{NVD: srv.URL, KEV: srv.URL + "/kev", JVN: srv.URL},
			Limits:   Limits{MaxCoreUSize: 1 << 20, MaxTextUSize: 1 << 20},
			FirstNVD: 2026, FirstJVN: 2026, Now: time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)}
	}
	sign := func(dir string) {
		b, err := os.ReadFile(filepath.Join(dir, "v1", "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, "v1", "manifest.sig"), dataset.Sign(b, key), 0o644)
	}
	ctx := context.Background()

	man, err := Publish(ctx, f, opts(src.site))
	if err != nil {
		t.Fatal(err)
	}
	sign(src.site)
	if man.Coverage.Products != 1 || man.Coverage.Ranges != 1 || man.Sources[2].Records != 1 {
		t.Fatalf("%+v %+v", man.Coverage, man.Sources)
	}

	// 同じ入力からは同じバイト列
	again, err := Publish(ctx, f, opts(t.TempDir()))
	if err != nil || again.Core != man.Core || again.Text != man.Text {
		t.Fatalf("再現性: %v %+v %+v", err, again.Core, man.Core)
	}

	// 変化がなければ確認日時だけ更新する
	o := opts(t.TempDir())
	o.PrevURL, o.Now = srv.URL+"/site/", o.Now.Add(24*time.Hour)
	ref, err := Publish(ctx, f, o)
	if err != nil || !ref.GeneratedAt.Equal(man.GeneratedAt) || !ref.CheckedAt.Equal(o.Now) || ref.Core != man.Core {
		t.Fatalf("refresh: %v %+v", err, ref)
	}
	if _, err := os.Stat(filepath.Join(o.Out, "v1", man.Core.Name)); err != nil {
		t.Fatal("本体がコピーされていない:", err)
	}

	// KEVが変われば作り直す
	src.kevVer = "2"
	o = opts(t.TempDir())
	o.PrevURL, o.Now = srv.URL+"/site/", o.Now.Add(48*time.Hour)
	if m, err := Publish(ctx, f, o); err != nil || !m.GeneratedAt.Equal(o.Now) {
		t.Fatalf("rebuild: %v", err)
	}

	// ハッシュが合わなければ公開しない
	src.badSHA = true
	if _, err := Publish(ctx, f, opts(t.TempDir())); err == nil {
		t.Fatal("sha256の不一致を受け付けた")
	}
	src.badSHA = false

	// 署名が違う公開物は信用しない
	os.WriteFile(filepath.Join(src.site, "v1", "manifest.sig"), []byte("AAAA\n"), 0o644)
	o = opts(t.TempDir())
	o.PrevURL = srv.URL + "/site/"
	if _, err := Publish(ctx, f, o); err == nil {
		t.Fatal("署名の不一致を受け付けた")
	}
	sign(src.site)

	// JVNが停止していても公開できる
	src.jvnDown = true
	m, err := Publish(ctx, f, opts(t.TempDir()))
	if err != nil || m.Sources[2].Note == "" {
		t.Fatalf("JVN停止: %v %+v", err, m)
	}
}

func TestGates(t *testing.T) {
	prev := &dataset.Manifest{Coverage: dataset.Coverage{CVEs: 1000, Products: 100, Ranges: 1000,
		ByYear: map[string]int{"2025": 1000}, CPEByYear: map[string]int{"2025": 900}}}
	good := &dataset.Manifest{Coverage: prev.Coverage}
	if err := CheckGates(prev, good, 10, Limits{MaxCoreUSize: 1, MaxTextUSize: 1}); err != nil {
		t.Fatal(err)
	}
	bad := []dataset.Coverage{
		{CVEs: 900, Products: 100, Ranges: 1000, ByYear: map[string]int{"2025": 900}, CPEByYear: map[string]int{"2025": 850}},
		{CVEs: 1000, Products: 100, Ranges: 1000, ByYear: map[string]int{"2025": 1000}, CPEByYear: map[string]int{"2025": 500}},
		{CVEs: 1000, Products: 80, Ranges: 1000, ByYear: map[string]int{"2025": 1000}, CPEByYear: map[string]int{"2025": 900}},
		{CVEs: 1000, Products: 100, Ranges: 500, ByYear: map[string]int{"2025": 1000}, CPEByYear: map[string]int{"2025": 900}},
	}
	for i, c := range bad {
		if CheckGates(prev, &dataset.Manifest{Coverage: c}, 10, Limits{MaxCoreUSize: 1, MaxTextUSize: 1}) == nil {
			t.Errorf("case %d が通ってしまった", i)
		}
	}
	if CheckGates(nil, good, 10, DefaultLimits) == nil {
		t.Error("下限を下回るデータが通ってしまった")
	}
}

// CVE の複製には、MITRE の著作権表示と条件文を付ける。
func TestNoticesCarryCVELicense(t *testing.T) {
	got := strings.Join(notices(2027), "\n")
	for _, want := range []string{"Copyright © 1999-2027, The MITRE Corporation", "CVE Usage: MITRE hereby grants you", "and this license in any such copy.", "NVD", "JVN iPedia"} {
		if !strings.Contains(got, want) {
			t.Errorf("表示がない: %s", want)
		}
	}
}
