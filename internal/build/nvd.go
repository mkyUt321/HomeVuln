package build

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"homevuln/internal/dataset"
)

// Entry は1件のCVEから照合に必要な情報を取り出したもの。
type Entry struct {
	ID     string
	Desc   string
	Score  float64
	HasCPE bool // 何らかのCPE情報がある（アプリ以外も含む）
	Ranges []ProductRange
	// Affected は CPE がない場合の、開発元の affected 欄
	Affected []AffectedProduct
}

// ProductRange は製品ごとの版の条件。
type ProductRange struct {
	Vendor, Product string
	R               dataset.Range // R.CVE は組み立て時に入れる
}

type nvdCVE struct {
	ID           string `json:"id"`
	Status       string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Tags []struct {
		Tags []string `json:"tags"`
	} `json:"cveTags"`
	Metrics        map[string][]nvdMetric `json:"metrics"`
	Configurations []nvdConfig            `json:"configurations"`
	Affected       json.RawMessage        `json:"affected"`
}

type nvdMetric struct {
	Type string `json:"type"`
	Data struct {
		Score float64 `json:"baseScore"`
	} `json:"cvssData"`
}

type nvdConfig struct {
	Operator string    `json:"operator"`
	Negate   bool      `json:"negate"`
	Nodes    []nvdNode `json:"nodes"`
}

type nvdNode struct {
	Operator string     `json:"operator"`
	Negate   bool       `json:"negate"`
	Matches  []nvdMatch `json:"cpeMatch"`
}

type nvdMatch struct {
	Vulnerable bool   `json:"vulnerable"`
	Criteria   string `json:"criteria"`
	VSI        string `json:"versionStartIncluding"`
	VSE        string `json:"versionStartExcluding"`
	VEI        string `json:"versionEndIncluding"`
	VEE        string `json:"versionEndExcluding"`
}

// cpe は CPE 2.3 の各欄。
type cpe struct {
	Part, Vendor, Product, Version, Update, Edition, Lang, SWEdition, TargetSW string
}

// parseCPE は "cpe:2.3:..." を欄に分ける。"\:" などのエスケープは外す。
func parseCPE(s string) (cpe, bool) {
	var fields []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			cur.WriteByte(s[i])
		case s[i] == ':':
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(s[i])
		}
	}
	fields = append(fields, cur.String())
	if len(fields) < 11 || fields[0] != "cpe" || fields[1] != "2.3" {
		return cpe{}, false
	}
	return cpe{fields[2], fields[3], fields[4], fields[5], fields[6], fields[7], fields[8], fields[9], fields[10]}, true
}

// verdict は「Windows上の製品版に当てはまるか」の構築時点の評価。
type verdict int

const (
	keep    verdict = iota // 当てはまる
	drop                   // 当てはまらない
	unclear                // 機械的には分からない
)

func isAny(s string) bool { return s == "" || s == "*" || s == "-" }

var otherOS = map[string]bool{
	"mac_os_x": true, "macos": true, "mac_os": true, "mac": true, "linux": true, "linux_kernel": true, "android": true,
	"iphone_os": true, "ios": true, "ipados": true, "ipad_os": true, "chrome_os": true, "unix": true, "freebsd": true,
	"watchos": true, "tvos": true, "visionos": true,
}

var preUpdate = regexp.MustCompile(`(?i)rc|beta|alpha|preview|milestone|dev|snapshot|nightly|canary|^m\d`)

func targetVerdict(c cpe) verdict {
	switch t := strings.ToLower(c.TargetSW); {
	case isAny(t), strings.HasPrefix(t, "windows"), strings.HasPrefix(t, "microsoft_windows"):
		return keep
	case otherOS[t]:
		return drop
	}
	return unclear
}

func updateVerdict(c cpe) verdict {
	switch {
	case isAny(c.Update):
		return keep
	case preUpdate.MatchString(c.Update):
		return drop // 正式版には当てはまらない
	}
	return unclear
}

// platformVerdict は「この条件のプラットフォームが必要」を、Windows PCとして評価する。
func platformVerdict(c cpe) verdict {
	if c.Part != "o" || strings.HasSuffix(c.Product, "_firmware") {
		return unclear // 別のソフトや機器が必要
	}
	if c.Vendor == "microsoft" && strings.HasPrefix(c.Product, "windows") {
		if c.Product == "windows" && isAny(c.Version) {
			return keep
		}
		return unclear // 特定のWindowsの版だけ
	}
	return drop // 他のOS
}

// groupVerdict は OR の条件群。
func groupVerdict(ms []nvdMatch) verdict {
	out := drop
	for _, m := range ms {
		c, ok := parseCPE(m.Criteria)
		if !ok {
			out = unclear
			continue
		}
		switch platformVerdict(c) {
		case keep:
			return keep
		case unclear:
			out = unclear
		}
	}
	return out
}

func worse(a, b verdict) verdict {
	switch {
	case a == drop || b == drop:
		return drop
	case a == unclear || b == unclear:
		return unclear
	}
	return keep
}

// configCondition は構成の i 番目のノードに付く前提条件を評価する。
func configCondition(conf nvdConfig, i int) verdict {
	out := keep
	if conf.Negate || conf.Nodes[i].Negate || (conf.Nodes[i].Operator == "AND" && len(conf.Nodes[i].Matches) > 1) {
		out = unclear
	}
	if conf.Operator != "AND" {
		return out
	}
	for j, n := range conf.Nodes {
		if j == i {
			continue
		}
		v := unclear
		hasVulnerable := false
		for _, m := range n.Matches {
			hasVulnerable = hasVulnerable || m.Vulnerable
		}
		if !hasVulnerable && !n.Negate {
			v = groupVerdict(n.Matches)
		}
		out = worse(out, v)
	}
	return out
}

func cvss(m map[string][]nvdMetric) float64 {
	for _, key := range []string{"cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"} {
		ms := m[key]
		if len(ms) == 0 {
			continue
		}
		for _, x := range ms {
			if x.Type == "Primary" {
				return x.Data.Score
			}
		}
		return ms[0].Data.Score
	}
	return 0
}

func truncate(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// textRunes は根拠文の最大文字数。
const textRunes = 300

// toEntry は却下・係争中のCVEを除いて変換する。
func toEntry(c *nvdCVE) (Entry, bool) {
	if c.Status == "Rejected" {
		return Entry{}, false
	}
	for _, t := range c.Tags {
		for _, s := range t.Tags {
			if strings.Contains(strings.ToLower(s), "disputed") {
				return Entry{}, false
			}
		}
	}
	e := Entry{ID: c.ID, Score: cvss(c.Metrics)}
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			e.Desc = truncate(d.Value, textRunes)
			break
		}
	}
	seen := map[ProductRange]bool{}
	for _, conf := range c.Configurations {
		for i, node := range conf.Nodes {
			cond := configCondition(conf, i)
			for _, m := range node.Matches {
				p, ok := parseCPE(m.Criteria)
				if !ok {
					continue
				}
				e.HasCPE = true
				if !m.Vulnerable || p.Part != "a" || isAny(p.Vendor) || isAny(p.Product) {
					continue
				}
				v := worse(cond, worse(targetVerdict(p), updateVerdict(p)))
				if v == drop {
					continue
				}
				r := dataset.Range{VSI: m.VSI, VSE: m.VSE, VEI: m.VEI, VEE: m.VEE, Unknown: v == unclear}
				if p.Version != "*" {
					r.Ver = p.Version
				}
				if !isAny(p.SWEdition) {
					r.Edition = strings.ToLower(p.SWEdition)
				}
				pr := ProductRange{p.Vendor, p.Product, r}
				if !seen[pr] {
					seen[pr] = true
					e.Ranges = append(e.Ranges, pr)
				}
			}
		}
	}
	if !e.HasCPE {
		e.Affected = parseAffected(c.Affected)
	}
	return e, true
}

// ParseNVD は年次フィード(2.0)を1件ずつ読み、fn に渡す。
func ParseNVD(r io.Reader, fn func(Entry)) (int, error) {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return 0, errors.New("NVDフィードの形式が不正です")
	}
	total := -1
	n := 0
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return n, err
		}
		switch key {
		case "totalResults":
			total = 0 // null の場合も件数を確かめる
			if err := dec.Decode(&total); err != nil {
				return n, err
			}
		case "vulnerabilities":
			if t, err := dec.Token(); err != nil || t != json.Delim('[') {
				return n, errors.New("vulnerabilities が配列ではありません")
			}
			for dec.More() {
				var v struct {
					CVE nvdCVE `json:"cve"`
				}
				if err := dec.Decode(&v); err != nil {
					return n, err
				}
				n++
				if e, ok := toEntry(&v.CVE); ok {
					fn(e)
				}
			}
			if _, err := dec.Token(); err != nil {
				return n, err
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return n, err
			}
		}
	}
	if _, err := dec.Token(); err != nil {
		return n, err
	}
	if total >= 0 && total != n {
		return n, fmt.Errorf("NVDの件数が一致しません: totalResults=%d 実際=%d", total, n)
	}
	return n, nil
}
