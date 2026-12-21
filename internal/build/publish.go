package build

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"homevuln/internal/dataset"
)

// Version は構築処理の版。出力が変わる変更をしたら増やす（指紋に含まれ、再構築される）。
const Version = "2"

// MinClient はこのデータを読める exe の最小の版。
const MinClient = "1.0.0"

// Sources はデータ源のURL。テストで差し替える。
type Sources struct {
	NVD string // .../nvdcve-2.0-<year>.{json.gz,meta} の親
	KEV string
	JVN string // .../jvndb_<year>.rdf の親
}

// DefaultSources は公開データの場所。
var DefaultSources = Sources{
	NVD: "https://nvd.nist.gov/feeds/json/cve/2.0",
	KEV: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
	JVN: "https://jvndb.jvn.jp/ja/rss/years",
}

// Notices は出典の表示。
var Notices = []string{
	"This product uses data from the NVD but is not endorsed or certified by the NVD. Source data: National Vulnerability Database, National Institute of Standards and Technology (NIST). HomeVuln has filtered and reformatted it and shortened descriptions, so this is not NVD-provided content.",
	"CISA Known Exploited Vulnerabilities Catalog (CC0 1.0).",
	"脆弱性対策情報データベース JVN iPedia (https://jvn.jp/) の情報を、抽出し300字までに短縮して利用しており、原文そのままではありません。生成AIによる解説を使った場合、その解説は JVN iPedia などの情報を生成AIが要約・加工したものです。",
}

// cveLicense は CVE の利用条件（https://www.cve.org/Legal/TermsOfUse）。
// 説明文などの複製には、MITRE の著作権表示とこの条件文を付ける必要がある。
const cveLicense = "CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license " +
	"to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities " +
	"and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation " +
	"and this license in any such copy."

// notices は配布データに付ける表示。年は構築した日のもの。
func notices(year int) []string {
	return append(slices.Clone(Notices),
		fmt.Sprintf("CVE records: Copyright © 1999-%d, The MITRE Corporation. CVE is a trademark of The MITRE Corporation.", year),
		cveLicense)
}

// Options は1回の実行の設定。
type Options struct {
	Out, Work string
	PrevURL   string // 公開中のサイトのURL（"…/" まで）。空なら前回なし
	Keys      []ed25519.PublicKey
	Rules     dataset.Rules
	Force     bool
	Sources   Sources
	Limits    Limits
	FirstNVD  int // NVDの最初の年
	FirstJVN  int
	Now       time.Time
	Verify    func(*dataset.Core) error // 既知の版に対する照合の確認
}

type kevFeed struct {
	Version  string    `json:"catalogVersion"`
	Released time.Time `json:"dateReleased"`
	Vulns    []struct {
		ID string `json:"cveID"`
	} `json:"vulnerabilities"`
}

type nvdYear struct {
	year     int
	sha      string
	modified time.Time
}

type jvnYear struct {
	year int
	lm   string
	note string
}

// Publish は Out にサイト一式（署名前の manifest と本体）を作る。
func Publish(ctx context.Context, f *Fetcher, o Options) (*dataset.Manifest, error) {
	prev, err := fetchPrev(ctx, f, o)
	if err != nil {
		return nil, fmt.Errorf("公開中のデータを確認できません: %w", err)
	}

	kevRaw, err := f.Bytes(ctx, o.Sources.KEV, 50<<20)
	if err != nil {
		return nil, err
	}
	var kev kevFeed
	if err := json.Unmarshal(kevRaw, &kev); err != nil || len(kev.Vulns) == 0 {
		return nil, fmt.Errorf("KEVを読めません: %v", err)
	}
	nvd, err := nvdMetas(ctx, f, o)
	if err != nil {
		return nil, err
	}
	jvn, jvnNote := jvnHeads(ctx, f, o)

	rulesJSON, err := json.Marshal(o.Rules)
	if err != nil {
		return nil, err
	}
	var nvdSum, jvnSum strings.Builder
	var nvdUpdated time.Time
	for _, y := range nvd {
		nvdSum.WriteString(y.sha)
		if y.modified.After(nvdUpdated) {
			nvdUpdated = y.modified
		}
	}
	var jvnUpdated time.Time
	for _, y := range jvn {
		fmt.Fprintf(&jvnSum, "%d=%s;", y.year, y.lm)
		if t, err := time.Parse(time.RFC1123, y.lm); err == nil && t.After(jvnUpdated) {
			jvnUpdated = t
		}
	}
	fp := map[string]string{
		"builder": Version + ":" + dataset.SHA256Hex(rulesJSON),
		"nvd":     dataset.SHA256Hex([]byte(nvdSum.String())),
		"kev":     kev.Version,
		"jvn":     dataset.SHA256Hex([]byte(jvnSum.String())),
	}

	if prev != nil && !o.Force && maps.Equal(prev.Fingerprints, fp) {
		f.Log("データ源に変化がないため、確認日時だけを更新します")
		return refresh(ctx, f, o, prev)
	}

	col := NewCollector()
	for _, v := range kev.Vulns {
		col.AddKEV(v.ID)
	}
	nvdCount, err := loadNVD(ctx, f, o, nvd, col)
	if err != nil {
		return nil, err
	}
	jvnCount, note := loadJVN(ctx, f, o, jvn, col)
	if note != "" {
		jvnNote = strings.TrimSpace(jvnNote + " " + note)
	}

	core, ids, text, cov := col.Assemble(o.Rules)
	if o.Verify != nil {
		if err := o.Verify(core); err != nil {
			return nil, fmt.Errorf("照合の確認に失敗しました: %w", err)
		}
	}
	var coreBuf, textBuf bytes.Buffer
	if err := core.Encode(&coreBuf); err != nil {
		return nil, err
	}
	if err := dataset.EncodeText(&textBuf, ids, text); err != nil {
		return nil, err
	}
	man := &dataset.Manifest{
		Schema: dataset.Schema, GeneratedAt: o.Now, CheckedAt: o.Now, MinClient: MinClient,
		Coverage: cov, Notices: notices(o.Now.Year()), Fingerprints: fp,
		Sources: []dataset.Source{
			{Name: "NVD", Updated: nvdUpdated.UTC(), Records: nvdCount},
			{Name: "CISA KEV", Updated: kev.Released.UTC(), Records: len(kev.Vulns)},
			{Name: "JVN iPedia", Updated: jvnUpdated.UTC(), Records: jvnCount, Note: jvnNote},
		},
	}
	dir := filepath.Join(o.Out, fmt.Sprintf("v%d", dataset.Schema))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if man.Core, err = writeGzip(dir, "core", coreBuf.Bytes()); err != nil {
		return nil, err
	}
	if man.Text, err = writeGzip(dir, "text", textBuf.Bytes()); err != nil {
		return nil, err
	}
	if err := CheckGates(prev, man, len(kev.Vulns), o.Limits); err != nil {
		return nil, fmt.Errorf("品質ゲート: %w", err)
	}
	return man, writeSite(o.Out, dir, man)
}

func writeSite(root, dir string, man *dataset.Manifest) error {
	b, err := json.MarshalIndent(man, "", " ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), append(b, '\n'), 0o644); err != nil {
		return err
	}
	page := "<!doctype html><meta charset=\"utf-8\"><title>HomeVuln data</title>" +
		"<p>HomeVuln の脆弱性データです。</p><ul><li>" + strings.Join(man.Notices, "</li><li>") + "</li></ul>\n"
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte(page), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, ".nojekyll"), nil, 0o644)
}

func writeGzip(dir, prefix string, data []byte) (dataset.FileRef, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return dataset.FileRef{}, err
	}
	if _, err := zw.Write(data); err != nil {
		return dataset.FileRef{}, err
	}
	if err := zw.Close(); err != nil {
		return dataset.FileRef{}, err
	}
	sum := dataset.SHA256Hex(buf.Bytes())
	ref := dataset.FileRef{Name: fmt.Sprintf("%s-%s.gz", prefix, sum[:16]), SHA256: sum,
		Size: int64(buf.Len()), USize: int64(len(data))}
	return ref, os.WriteFile(filepath.Join(dir, ref.Name), buf.Bytes(), 0o644)
}

func siteURL(base, name string) string {
	return strings.TrimRight(base, "/") + fmt.Sprintf("/v%d/%s", dataset.Schema, name)
}

// fetchPrev は公開中の manifest を取得して署名を確認する。まだ公開がなければ nil。
func fetchPrev(ctx context.Context, f *Fetcher, o Options) (*dataset.Manifest, error) {
	if o.PrevURL == "" {
		return nil, nil
	}
	raw, err := f.Bytes(ctx, siteURL(o.PrevURL, "manifest.json"), 1<<20)
	if errors.Is(err, ErrNotFound) {
		f.Log("公開中のデータはまだありません")
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sig, err := f.Bytes(ctx, siteURL(o.PrevURL, "manifest.sig"), 4096)
	if err != nil {
		return nil, err
	}
	if err := dataset.Verify(raw, sig, o.Keys); err != nil {
		return nil, err
	}
	var m dataset.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// refresh は公開中の本体をそのまま使い、確認日時だけを新しくする。
func refresh(ctx context.Context, f *Fetcher, o Options, prev *dataset.Manifest) (*dataset.Manifest, error) {
	dir := filepath.Join(o.Out, fmt.Sprintf("v%d", dataset.Schema))
	for _, ref := range []dataset.FileRef{prev.Core, prev.Text} {
		if ref.Name != filepath.Base(ref.Name) {
			return nil, errors.New("manifest のファイル名が不正です")
		}
		err := f.File(ctx, siteURL(o.PrevURL, ref.Name), filepath.Join(dir, ref.Name), func(tmp string) error {
			b, err := os.ReadFile(tmp)
			if err == nil && dataset.SHA256Hex(b) != ref.SHA256 {
				err = errors.New("sha256 が一致しません")
			}
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	man := *prev
	man.CheckedAt = o.Now
	return &man, writeSite(o.Out, dir, &man)
}

func nvdMetas(ctx context.Context, f *Fetcher, o Options) ([]nvdYear, error) {
	var out []nvdYear
	for y := o.FirstNVD; y <= o.Now.Year(); y++ {
		b, err := f.Bytes(ctx, fmt.Sprintf("%s/nvdcve-2.0-%d.meta", o.Sources.NVD, y), 4096)
		if errors.Is(err, ErrNotFound) && y == o.Now.Year() && o.Now.Month() == time.January {
			continue // 年が変わった直後は、まだないことがある
		}
		if err != nil {
			return nil, err
		}
		sha, mod, err := parseMeta(b)
		if err != nil {
			return nil, fmt.Errorf("%d年の .meta: %w", y, err)
		}
		out = append(out, nvdYear{y, sha, mod})
	}
	return out, nil
}

func loadNVD(ctx context.Context, f *Fetcher, o Options, years []nvdYear, col *Collector) (int, error) {
	total := 0
	for _, y := range years {
		path := filepath.Join(o.Work, "raw", fmt.Sprintf("nvdcve-2.0-%d.json.gz", y.year))
		if sum, err := gzipSHA256(path); err != nil || sum != y.sha {
			url := fmt.Sprintf("%s/nvdcve-2.0-%d.json.gz", o.Sources.NVD, y.year)
			err := f.File(ctx, url, path, func(tmp string) error {
				sum, err := gzipSHA256(tmp)
				if err == nil && sum != y.sha {
					err = errors.New("sha256 が .meta と一致しません")
				}
				return err
			})
			if err != nil {
				return 0, err
			}
		}
		n, err := readFile(path, func(r io.Reader) (int, error) {
			zr, err := gzip.NewReader(r)
			if err != nil {
				return 0, err
			}
			return ParseNVD(zr, col.AddCVE)
		})
		if err != nil {
			return 0, fmt.Errorf("%d年のNVD: %w", y.year, err)
		}
		f.Log("NVD %d: %d件", y.year, n)
		total += n
	}
	return total, nil
}

func jvnPath(o Options, year int) string {
	return filepath.Join(o.Work, "raw", fmt.Sprintf("jvndb_%d.rdf", year))
}

// jvnHeads は JVN の更新日時を調べる。JVN は任意の情報源なので、失敗しても続ける。
func jvnHeads(ctx context.Context, f *Fetcher, o Options) ([]jvnYear, string) {
	var out []jvnYear
	failed := 0
	for y := o.FirstJVN; y <= o.Now.Year(); y++ {
		lm, err := f.LastModified(ctx, fmt.Sprintf("%s/jvndb_%d.rdf", o.Sources.JVN, y))
		switch {
		case errors.Is(err, ErrNotFound):
			continue
		case err != nil:
			failed++
			cached, _ := os.ReadFile(jvnPath(o, y) + ".lm")
			out = append(out, jvnYear{y, string(cached), "cached"})
			if failed >= 3 { // 停止中なら早めにあきらめる
				return out, "JVNに接続できないため、一部は前回の内容です。"
			}
		default:
			out = append(out, jvnYear{year: y, lm: lm})
		}
	}
	if failed > 0 {
		return out, "JVNの一部は前回の内容です。"
	}
	return out, ""
}

func loadJVN(ctx context.Context, f *Fetcher, o Options, years []jvnYear, col *Collector) (int, string) {
	total, missing := 0, 0
	for _, y := range years {
		path := jvnPath(o, y.year)
		cached, _ := os.ReadFile(path + ".lm")
		if _, err := os.Stat(path); y.note == "" && (err != nil || y.lm == "" || string(cached) != y.lm) {
			url := fmt.Sprintf("%s/jvndb_%d.rdf", o.Sources.JVN, y.year)
			err := f.File(ctx, url, path, func(tmp string) error {
				_, err := readFile(tmp, func(r io.Reader) (int, error) { return ParseJVN(r, func(JVNItem) {}) })
				return err
			})
			if err == nil {
				os.WriteFile(path+".lm", []byte(y.lm), 0o644)
			} else {
				f.Log("JVN %d: %v（前回の内容を使います）", y.year, err)
			}
		}
		var items []JVNItem
		n, err := readFile(path, func(r io.Reader) (int, error) {
			return ParseJVN(r, func(it JVNItem) { items = append(items, it) })
		})
		if err != nil {
			missing++
			continue
		}
		for _, it := range items {
			col.AddJVN(it)
		}
		total += n
	}
	f.Log("JVN: %d件", total)
	if missing > 0 {
		return total, fmt.Sprintf("JVNの%d年分を取得できませんでした。", missing)
	}
	return total, ""
}

func readFile(path string, fn func(io.Reader) (int, error)) (int, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	return fn(file)
}
