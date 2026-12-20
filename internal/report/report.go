// Package report は診断結果を HTML と JSON のレポートにする。
package report

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"homevuln/internal/dataset"
	"homevuln/internal/feed"
	"homevuln/internal/match"
)

// Schema は JSON レポートの形式の版。
const Schema = 1

// Report は診断結果全体。PC名やユーザー名は含めない。
type Report struct {
	Schema       int            `json:"schema"`
	Tool         string         `json:"tool"`
	CreatedAt    time.Time      `json:"created_at"`
	Data         DataInfo       `json:"data"`
	Freshness    feed.Freshness `json:"freshness"`
	Summary      Summary        `json:"summary"`
	Affected     []Item         `json:"affected"`
	Undetermined []match.Result `json:"undetermined"`
	NotAffected  []match.Result `json:"not_affected"`
	AI           AIInfo         `json:"ai"`
}

// DataInfo は使ったデータの素性。
type DataInfo struct {
	GeneratedAt time.Time        `json:"generated_at"`
	CheckedAt   time.Time        `json:"checked_at"`
	Sources     []dataset.Source `json:"sources"`
	FirstYear   int              `json:"first_year"`
	LastYear    int              `json:"last_year"`
	CVEs        int              `json:"cves"`
	NoCPE       int              `json:"no_cpe"`
	Notices     []string         `json:"notices"`
}

// Summary は件数。
type Summary struct {
	Detected     int `json:"detected"`
	Judged       int `json:"judged"`
	Affected     int `json:"affected"`
	NotAffected  int `json:"not_affected"`
	Undetermined int `json:"undetermined"`
	KEVApps      int `json:"kev_apps"`
}

// Item は影響があるソフト。
type Item struct {
	match.Result
	MaxCVSS     float64      `json:"max_cvss"`
	KEVCount    int          `json:"kev_count"`
	Action      string       `json:"action"`
	Explanation *Explanation `json:"explanation,omitempty"`
}

// Explanation はAIが書いた参考説明。
type Explanation struct {
	Overview string   `json:"overview"`
	Impact   string   `json:"impact"`
	Action   string   `json:"action"`
	Refs     []string `json:"refs"`
}

// AIInfo は生成AIの利用状況。
type AIInfo struct {
	Used     bool   `json:"used"`
	Provider string `json:"provider,omitempty"`
	Model    string `json:"model,omitempty"`
	Note     string `json:"note,omitempty"`
}

// New は判定結果からレポートを組み立てる。
func New(tool string, now time.Time, m *dataset.Manifest, results []match.Result) *Report {
	r := &Report{Schema: Schema, Tool: tool, CreatedAt: now, Freshness: feed.CheckFreshness(m, now),
		Data: DataInfo{GeneratedAt: m.GeneratedAt, CheckedAt: m.CheckedAt, Sources: m.Sources,
			FirstYear: m.Coverage.FirstYear, LastYear: m.Coverage.LastYear, CVEs: m.Coverage.CVEs,
			NoCPE: m.Coverage.NoCPE, Notices: m.Notices},
		Affected: []Item{}, Undetermined: []match.Result{}, NotAffected: []match.Result{}}
	for _, res := range results {
		r.Summary.Detected++
		switch res.Status {
		case match.Affected:
			r.Affected = append(r.Affected, newItem(res))
		case match.NotAffected:
			r.NotAffected = append(r.NotAffected, res)
		default:
			r.Undetermined = append(r.Undetermined, res)
		}
	}
	slices.SortStableFunc(r.Affected, func(a, b Item) int {
		return cmp.Or(cmp.Compare(min(b.KEVCount, 1), min(a.KEVCount, 1)), cmp.Compare(b.MaxCVSS, a.MaxCVSS),
			cmp.Compare(b.KEVCount, a.KEVCount))
	})
	r.Summary.Affected, r.Summary.NotAffected, r.Summary.Undetermined = len(r.Affected), len(r.NotAffected), len(r.Undetermined)
	r.Summary.Judged = r.Summary.Affected + r.Summary.NotAffected
	for _, it := range r.Affected {
		if it.KEVCount > 0 {
			r.Summary.KEVApps++
		}
	}
	return r
}

func newItem(res match.Result) Item {
	it := Item{Result: res}
	var best match.Version
	fixed, unfixed := "", false
	// 修正がアルファ版などにしかない版は、正式版が出ていないとみなして案内しない
	var pre []match.Version
	for _, f := range res.Findings {
		if v, ok := match.ParseVersion(f.Fixed); ok && v.Pre {
			pre = append(pre, v)
		}
	}
	for _, f := range res.Findings {
		it.MaxCVSS = max(it.MaxCVSS, f.Score)
		if f.KEV {
			it.KEVCount++
		}
		v, ok := match.ParseVersion(f.Fixed)
		if !ok || slices.ContainsFunc(pre, func(p match.Version) bool { return match.SameRelease(v, p) }) {
			unfixed = true
			continue
		}
		if fixed == "" || match.Compare(v, best) > 0 {
			fixed, best = f.Fixed, v
		}
	}
	switch {
	case fixed == "":
		it.Action = "最新版に更新してください（修正版の番号はデータにありません。提供元の案内を確認してください）"
	case unfixed:
		it.Action = fmt.Sprintf("%s 以降の最新版に更新してください（修正版が分からないCVEもあります）", fixed)
	default:
		it.Action = fmt.Sprintf("%s 以降に更新してください", fixed)
	}
	return it
}

// ReasonText は判定不能の理由の説明。
func ReasonText(r match.Reason) string {
	switch r {
	case match.ReasonNoCandidate:
		return "対応する製品を特定できませんでした"
	case match.ReasonAmbiguous:
		return "候補の製品が複数あり、特定できませんでした"
	case match.ReasonVersion:
		return "版を読み取れないか、正式版ではありません"
	case match.ReasonCondition:
		return "影響する条件（構成や他のソフト）を判断できませんでした"
	case match.ReasonNoRange:
		return "影響する版の範囲がデータにありません"
	case match.ReasonExcluded:
		return "ランタイムやドライバなど、診断の対象外の部品です"
	case match.ReasonRejected:
		return "診断の対象外にしています"
	}
	return "判定できませんでした"
}

// Group は理由ごとの判定不能の一覧。
type Group struct {
	Reason  match.Reason
	Text    string
	Results []match.Result
}

// Groups は判定不能を、確認の価値が高い理由の順にまとめる。
func (r *Report) Groups() []Group {
	var out []Group
	for _, reason := range []match.Reason{match.ReasonNoRange, match.ReasonCondition, match.ReasonVersion,
		match.ReasonAmbiguous, match.ReasonNoCandidate, match.ReasonRejected, match.ReasonExcluded} {
		g := Group{Reason: reason, Text: ReasonText(reason)}
		for _, res := range r.Undetermined {
			if res.Reason == reason {
				g.Results = append(g.Results, res)
			}
		}
		if len(g.Results) > 0 {
			out = append(out, g)
		}
	}
	return out
}

// shownFindings は HTML に表示するCVEの件数。
const shownFindings = 10

//go:embed report.html.tmpl
var htmlTemplate string

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"date": func(t time.Time) string {
		if t.IsZero() {
			return "不明"
		}
		return t.Local().Format("2006-01-02 15:04")
	},
	"score": func(s float64) string {
		if s == 0 {
			return "未評価"
		}
		return fmt.Sprintf("%.1f", s)
	},
	"top":  func(f []match.Finding) []match.Finding { return f[:min(len(f), shownFindings)] },
	"rest": func(f []match.Finding) int { return max(len(f)-shownFindings, 0) },
	"join": strings.Join,
}).Parse(htmlTemplate))

// HTML はレポートをHTMLにする。埋め込む値はすべて自動でエスケープされる。
func (r *Report) HTML() ([]byte, error) {
	var b bytes.Buffer
	err := tmpl.Execute(&b, r)
	return b.Bytes(), err
}

// Save は dir に HTML と JSON を保存し、HTMLのパスを返す。既存のファイルは上書きしない。
func (r *Report) Save(dir string) (htmlPath, jsonPath string, err error) {
	page, err := r.HTML()
	if err != nil {
		return "", "", err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", "", err
	}
	stem := filepath.Join(dir, "HomeVuln_"+r.CreatedAt.Local().Format("20060102_150405"))
	for i := 1; i < 100; i++ {
		s := stem
		if i > 1 {
			s = fmt.Sprintf("%s_%d", stem, i)
		}
		htmlPath, jsonPath = s+".html", s+".json"
		err = writeNew(htmlPath, page)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err == nil {
			err = writeNew(jsonPath, data)
		}
		return htmlPath, jsonPath, err
	}
	return "", "", err
}

func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}
