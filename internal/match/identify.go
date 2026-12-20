// Package match はインストール済みソフトの製品同定と、版による影響判定を行う。
package match

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"homevuln/internal/dataset"
	"homevuln/internal/ir"
)

// App はインストール済みソフト1件。
type App struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Publisher string `json:"publisher"`
}

// Reason は判定できなかった理由。
type Reason string

const (
	ReasonNone        Reason = ""
	ReasonExcluded    Reason = "excluded_component" // ランタイム・ドライバ等
	ReasonRejected    Reason = "rule_rejected"      // 規則で対象外にしている
	ReasonNoCandidate Reason = "no_candidate"       // 対応する製品が見つからない
	ReasonAmbiguous   Reason = "ambiguous"          // 候補が複数あって決められない
	ReasonVersion     Reason = "version_unreadable" // 版を解釈できない
	ReasonCondition   Reason = "condition_unknown"  // 適用条件を評価できない
	ReasonNoRange     Reason = "no_range_info"      // 版の範囲情報がない
)

// CandidateCount は受理規則にかける検索結果の件数。
const CandidateCount = 10

// Matcher は製品辞書の検索索引と規則を持つ。
type Matcher struct {
	core      *dataset.Core
	index     *ir.Index
	byKey     map[string]int
	byName    map[string][]int // 語をつなげた製品名 → 製品
	newest    int              // 収録CVEの最も新しい年
	aliases   map[string][]string
	overrides []override
}

type override struct {
	dataset.Override
	name, publisher, versionFromName, versionStrip *regexp.Regexp
}

func words(cpeName string) []string {
	return ir.RawWords(strings.NewReplacer("_", " ", "-", " ").Replace(cpeName))
}

// NewMatcher は製品辞書からBM25索引を作る。
func NewMatcher(core *dataset.Core) *Matcher {
	m := &Matcher{core: core, index: ir.NewIndex(ir.TokenizeName), byKey: map[string]int{}, byName: map[string][]int{}, aliases: map[string][]string{}}
	for i := range core.Products {
		p := &core.Products[i]
		text := strings.Join(words(p.Vendor), " ") + " " + strings.Join(words(p.Name), " ")
		if len(p.Alt) > 0 {
			text += " " + strings.Join(p.Alt, " ")
		}
		m.index.Add(text)
		m.byKey[p.Key()] = i
		name := compact(words(p.Name))
		m.byName[name] = append(m.byName[name], i)
	}
	for _, c := range core.CVEs {
		m.newest = max(m.newest, cveYear(c.ID))
	}
	for publisher, vendors := range core.Rules.PublisherAliases {
		k := compact(publisherWords(publisher))
		m.aliases[k] = append(m.aliases[k], vendors...)
	}
	for _, o := range core.Rules.Overrides {
		c := override{Override: o}
		compile := func(s string) *regexp.Regexp {
			if s == "" {
				return nil
			}
			re, err := regexp.Compile("(?i)" + s)
			if err != nil {
				return nil
			}
			return re
		}
		c.name, c.publisher = compile(o.Name), compile(o.Publisher)
		c.versionFromName, c.versionStrip = compile(o.VersionFromName), compile(o.VersionStrip)
		if c.name != nil && (o.Publisher == "" || c.publisher != nil) {
			m.overrides = append(m.overrides, c)
		}
	}
	return m
}

var (
	excluded = regexp.MustCompile(`(?i)redistributable|runtime|driver|\bsdk\b|update for|hotfix|security update|` +
		`language pack|webview2|\.net (core|framework)|vc_redist|ドライバ|ランタイム`)
	brackets  = regexp.MustCompile(`[\(\[（【][^\)\]）】]*[\)\]）】]?`)
	kept      = regexp.MustCompile(`(?i)\b(esr|lts|beta|preview|canary|dev|insider|nightly)\b`)
	archWords = regexp.MustCompile(`(?i)\b(64|32)[- ]?bit\b|\b(x64|x86|amd64|arm64|win32|win64)\b`)
	verWords  = regexp.MustCompile(`(?i)\bv?\d+(\.\d+)+[a-z0-9.\-]*`)
)

var noise = map[string]bool{"version": true, "release": true, "edition": true, "user": true, "machine": true,
	"system": true, "windows": true, "for": true, "the": true, "ja": true, "jp": true, "en": true, "us": true,
	"community": true, "ide": true, "stable": true, "lts": true}

var publisherSuffix = map[string]bool{"inc": true, "incorporated": true, "llc": true, "ltd": true, "limited": true,
	"corp": true, "corporation": true, "co": true, "company": true, "gmbh": true, "ag": true, "ab": true, "sa": true,
	"srl": true, "bv": true, "oy": true, "plc": true, "kk": true, "foundation": true, "project": true, "team": true,
	"software": true, "technologies": true, "technology": true, "labs": true, "development": true, "developers": true,
	"developer": true, "community": true, "communications": true, "systems": true, "solutions": true,
	"contributors": true, "affiliates": true, "the": true, "and": true, "or": true, "its": true, "as": true, "sro": true}

// publisherWords は発行元から社名の語尾などを除いた語。
// 語尾の判定は空白で区切った単位で行う（"TeamViewer" から team を除かないため）。
func publisherWords(s string) []string {
	s = strings.ReplaceAll(s, "株式会社", " ")
	var out []string
	for _, field := range strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == '/' }) {
		bare := strings.ToLower(strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return r
			}
			return -1
		}, field))
		if !publisherSuffix[bare] {
			out = append(out, ir.RawWords(field)...)
		}
	}
	return out
}

func compact(ws []string) string { return strings.Join(ws, "") }

// cleanName は表示名からアーキテクチャ、版、括弧書きを取り除く。
// "PostgreSQL 16" のように末尾がメジャー版だけのときも取り除く。
func cleanName(a App) string {
	s := norm.NFKC.String(a.Name)
	s = brackets.ReplaceAllStringFunc(s, func(b string) string { return " " + strings.Join(kept.FindAllString(b, -1), " ") + " " })
	s = archWords.ReplaceAllString(s, " ")
	if len(a.Version) >= 3 {
		s = strings.ReplaceAll(s, a.Version, " ")
	}
	s = verWords.ReplaceAllString(s, " ")
	s = strings.TrimSpace(s)
	if major, _, ok := strings.Cut(a.Version, "."); ok && major != "" {
		s = strings.TrimSpace(strings.TrimSuffix(s, " "+major))
	}
	return s
}

// removeRun は、つなげると target になる連続した語を取り除く。
func removeRun(ws []string, target string) []string {
	if target == "" {
		return ws
	}
	for i := 0; i < len(ws); i++ {
		s := ""
		for j := i; j < len(ws) && len(s) < len(target); j++ {
			s += ws[j]
			if s == target {
				return append(append([]string{}, ws[:i]...), ws[j+1:]...)
			}
		}
	}
	return ws
}

// covers は表示名と製品名が双方向に一致するかを調べる。
// 表示名から発行元・ベンダー名と雑音の語を除いた残りが、製品名とちょうど一致しなければならない。
func covers(name []string, vendor, publisher []string, product string) bool {
	drop := map[string]bool{}
	for _, w := range append(append([]string{}, vendor...), publisher...) {
		drop[w] = true
	}
	for _, base := range [][]string{name, slices.DeleteFunc(slices.Clone(name), func(w string) bool { return noise[w] })} {
		noVendor := removeRun(base, compact(vendor))
		variants := [][]string{
			base,
			noVendor,
			removeRun(noVendor, compact(publisher)),
			slices.DeleteFunc(slices.Clone(base), func(w string) bool { return drop[w] }),
		}
		for _, v := range variants {
			if len(v) > 0 && compact(v) == product {
				return true
			}
		}
	}
	return false
}

// publisherMatches は発行元がCPEのベンダーを指すかを調べる。
func (m *Matcher) publisherMatches(publisher, vendor string) bool {
	full := compact(ir.RawWords(publisher))
	stripped := publisherWords(publisher)
	if full == "" {
		return false
	}
	pc := compact(stripped)
	if slices.Contains(m.aliases[pc], vendor) {
		return true
	}
	if compact(words(vendor)) == full { // "Audacity Team" と audacityteam
		return true
	}
	vw := publisherWords(strings.NewReplacer("_", " ", "-", " ", ".", " ").Replace(vendor))
	if len(vw) == 0 {
		return false
	}
	if compact(vw) == pc {
		return true
	}
	whole := ir.Unsplit(publisher) // "PostgreSQL Global Development Group" と postgresql
	return !slices.ContainsFunc(vw, func(w string) bool { return !slices.Contains(stripped, w) && !slices.Contains(whole, w) })
}

// Candidate はBM25の検索結果と、受理規則の結果。
type Candidate struct {
	Product     int
	Key         string
	Score       float64
	PublisherOK bool
	NameOK      bool
}

// Candidates は表示名と発行元で製品辞書を検索する。
func (m *Matcher) Candidates(a App, k int) []Candidate {
	clean := cleanName(a)
	name, pub := ir.RawWords(clean), publisherWords(a.Publisher)
	hits := m.index.Search(clean+" "+strings.Join(pub, " "), k)
	out := make([]Candidate, len(hits))
	for i, h := range hits {
		p := &m.core.Products[h.Doc]
		out[i] = Candidate{Product: h.Doc, Key: p.Key(), Score: h.Score,
			PublisherOK: m.publisherMatches(a.Publisher, p.Vendor),
			NameOK:      covers(name, words(p.Vendor), pub, compact(words(p.Name)))}
	}
	return out
}

// cveYear は "CVE-2024-1234" の年。
func cveYear(id string) int {
	if len(id) < 8 {
		return 0
	}
	y, _ := strconv.Atoi(id[4:8])
	return y
}

// Identification は製品同定の結果。
type Identification struct {
	Products []int  // Core.Products の添字（確定した製品）
	Version  string // 判定に使う版
	Reason   Reason // 確定できなかった理由
}

// Identify は受理規則を満たす製品だけを確定する。
func (m *Matcher) Identify(a App) Identification {
	id := Identification{Version: a.Version}
	for _, o := range m.overrides {
		if !o.name.MatchString(a.Name) || (o.publisher != nil && !o.publisher.MatchString(a.Publisher)) {
			continue
		}
		if o.Reject {
			id.Reason = ReasonRejected
			return id
		}
		for _, key := range o.Products {
			if i, ok := m.byKey[key]; ok {
				id.Products = append(id.Products, i)
			}
		}
		if len(id.Products) == 0 {
			id.Reason = ReasonNoCandidate
		}
		if o.versionFromName != nil {
			id.Version = ""
			if g := o.versionFromName.FindStringSubmatch(a.Name); len(g) > 1 {
				id.Version = g[1]
			}
		}
		if o.versionStrip != nil {
			id.Version = o.versionStrip.ReplaceAllString(id.Version, "")
		}
		return id
	}
	if excluded.MatchString(a.Name) {
		id.Reason = ReasonExcluded
		return id
	}

	type family struct {
		products []int
		score    float64
	}
	families := map[string]*family{}
	best := ""
	for _, c := range m.Candidates(a, CandidateCount) { // 点数の高い順
		if !c.PublisherOK || !c.NameOK {
			continue
		}
		key := compact(words(m.core.Products[c.Product].Name))
		if families[key] == nil {
			families[key] = &family{score: c.Score}
			// 製品名が長い（表示名をより多く説明する）系列を選ぶ
			if len(key) > len(best) {
				best = key
			}
		}
		families[key].products = append(families[key].products, c.Product)
	}
	if best == "" {
		id.Reason = ReasonNoCandidate
		return id
	}
	for key, f := range families {
		if key != best && len(key) == len(best) && f.score*1.2 > families[best].score && families[best].score*1.2 > f.score {
			id.Reason = ReasonAmbiguous
			return id
		}
	}
	for key, f := range families {
		if key != best && len(key) == len(best) && f.score > families[best].score {
			best = key
		}
	}
	id.Products = families[best].products
	// 検索の上位に入らなくても、同じ製品名で発行元が一致するものは同じ系列にする
	for _, i := range m.byName[best] {
		if !slices.Contains(id.Products, i) && m.publisherMatches(a.Publisher, m.core.Products[i].Vendor) {
			id.Products = append(id.Products, i)
		}
	}
	slices.Sort(id.Products)
	return id
}
