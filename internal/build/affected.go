package build

// NVD は一部の CVE にしか製品情報(CPE)を付けない。CPE のない CVE については、
// 開発元(CNA)が書いた affected 欄を読み、CPE にすでにある製品の版の条件として使う。
// 解釈できない書き方は「版の情報なし」(判定不能)にし、推測しない。

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"homevuln/internal/dataset"
	"homevuln/internal/match"
)

// AffectedProduct は affected 欄の製品1件を版の条件にしたもの。
type AffectedProduct struct {
	Vendor, Product string          // 開発元が書いた表記
	Ranges          []dataset.Range // 通常版
	ESR             []dataset.Range // 長期サポート版（Mozilla の系列ごとの修正版）
}

type affectedSource struct {
	Data []affectedData `json:"affectedData"`
}

type affectedData struct {
	Vendor        string            `json:"vendor"`
	Product       string            `json:"product"`
	DefaultStatus string            `json:"defaultStatus"`
	Platforms     []string          `json:"platforms"`
	Versions      []affectedVersion `json:"versions"`
}

type affectedVersion struct {
	Version         string `json:"version"`
	LessThan        string `json:"lessThan"`
	LessThanOrEqual string `json:"lessThanOrEqual"`
	VersionType     string `json:"versionType"`
	Status          string `json:"status"`
	Changes         []struct {
		At     string `json:"at"`
		Status string `json:"status"`
	} `json:"changes"`
}

// noVersion は「版の情報がない」条件。照合すると判定不能になる。
var noVersion = dataset.Range{Ver: "-"}

// parseAffected は affected 欄を読む。形式が想定外の場合は、その欄を使わない。
func parseAffected(raw json.RawMessage) []AffectedProduct {
	if len(raw) == 0 {
		return nil
	}
	var sources []affectedSource
	if json.Unmarshal(raw, &sources) != nil {
		return nil
	}
	var out []AffectedProduct
	for _, s := range sources {
		for _, d := range s.Data {
			if d.Vendor == "" || d.Product == "" || otherPlatformOnly(d.Platforms, d.Product) {
				continue
			}
			rel, esr := affectedRanges(d)
			if len(rel)+len(esr) > 0 {
				out = append(out, AffectedProduct{d.Vendor, d.Product, rel, esr})
			}
		}
	}
	return out
}

var (
	parenRE   = regexp.MustCompile(`\([^()]*\)`)
	otherOSRE = regexp.MustCompile(`(?i)^(linux|mac|macos|android|ios|ipados|chrome ?os|unix|freebsd)\b`)
	osWordRE  = regexp.MustCompile(`(?i)\b(linux|mac|macos|android|ios|ipados|iphone|ipad)\b`)
)

// otherPlatformOnly は、Windows以外だけの項目かを調べる。
func otherPlatformOnly(platforms []string, product string) bool {
	for _, p := range parenRE.FindAllString(product, -1) {
		if osWordRE.MatchString(p) && !strings.Contains(strings.ToLower(p), "windows") {
			return true
		}
	}
	if len(platforms) == 0 {
		return false
	}
	for _, p := range platforms {
		if !otherOSRE.MatchString(strings.TrimSpace(p)) {
			return false
		}
	}
	return true
}

// affectedRanges は1製品分の版の条件を返す。何も返さなければ、対象の版はない。
func affectedRanges(d affectedData) (rel, esr []dataset.Range) {
	var affected, unaffected []affectedVersion
	git := 0
	for _, v := range d.Versions {
		switch {
		case v.VersionType == "git" || v.VersionType == "original_commit_for_fix":
			git++
		case v.Status == "affected":
			affected = append(affected, v)
		case v.Status == "unaffected":
			unaffected = append(unaffected, v)
		}
	}
	if git > 0 && git == len(d.Versions) {
		return nil, nil // コミット番号だけの項目は版と比べられない
	}
	def := strings.ToLower(d.DefaultStatus)
	mozilla := compactName(d.Vendor) == "mozilla"
	// 修正版（影響のない区間）だけが書かれていて、それ以外が影響を受ける形
	if def == "affected" || (mozilla && def == "" && len(affected) == 0 && len(unaffected) > 0) {
		rel, esr, ok := complement(unaffected, mozilla)
		if ok {
			return rel, esr
		}
		// 書かれている区間は影響あり。それ以外の版は確定しない
		rel = listedRanges(affected)
		if !slices.Contains(rel, noVersion) {
			rel = append(rel, noVersion)
		}
		return rel, nil
	}
	if len(affected) == 0 {
		if def == "unaffected" {
			return nil, nil
		}
		return []dataset.Range{noVersion}, nil
	}
	return listedRanges(affected), nil
}

// listedRanges は「影響あり」の指定を条件にする。解釈できないものは「版の情報なし」にする。
func listedRanges(affected []affectedVersion) (out []dataset.Range) {
	seen := map[dataset.Range]bool{}
	for _, v := range affected {
		rs, ok := versionRange(v)
		if !ok {
			rs = noVersion
		}
		if !seen[rs] {
			seen[rs] = true
			out = append(out, rs)
		}
	}
	return out
}

// blankStart は「最初から」を表す書き方。
func blankStart(s string) bool {
	switch strings.ToLower(s) {
	case "", "0", "*", "unspecified", "n/a", "-":
		return true
	}
	return false
}

// nextBranch は "153.*" → "154"、"3.1.*" → "3.2"。
func nextBranch(s string) (start, next string, ok bool) {
	start, found := strings.CutSuffix(s, ".*")
	if !found {
		return "", "", false
	}
	parts := strings.Split(start, ".")
	n, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil {
		return "", "", false
	}
	parts[len(parts)-1] = strconv.Itoa(n + 1)
	return start, strings.Join(parts, "."), true
}

var (
	comparatorRE = regexp.MustCompile(`^(<=|>=|<|>|=)\s*[vV]?([0-9][0-9A-Za-z._+\-]*)$`)
	priorToRE    = regexp.MustCompile(`(?i)^(?:all )?(?:versions? )?(?:prior to|before) (?:version )?[vV]?([0-9][0-9A-Za-z._\-]*)$`)
	andPriorRE   = regexp.MustCompile(`(?i)^(?:versions? )?[vV]?([0-9][0-9A-Za-z._\-]*) (?:and|or) (?:prior|earlier|below)(?: versions?)?$`)
	exactRE      = regexp.MustCompile(`^[vV]?[0-9]+(\.[0-9]+)*[a-z]?$`)
	hyphenRE     = regexp.MustCompile(`^[vV]?([0-9]+(?:\.[0-9]+)+)(\s*)-\s*[vV]?([0-9]+(?:\.[0-9]+)+)$`)
	gitWindowsRE = regexp.MustCompile(`\.windows\.([0-9]+)`)
)

// normalizeVersion は Git for Windows の "2.53.0.windows.3" を、インストーラの版の
// 形 "2.53.0.3" にする（windows.1 は "2.53.0"）。比較記号の書き間違いも直す。
func normalizeVersion(s string) string {
	s = gitWindowsRE.ReplaceAllStringFunc(strings.TrimSpace(s), func(m string) string {
		if n := gitWindowsRE.FindStringSubmatch(m)[1]; n != "1" {
			return "." + n
		}
		return ""
	})
	// "=<" は "<=" の書き間違い
	return strings.NewReplacer("=<", "<=", "=>", ">=").Replace(s)
}

// versionRange は「影響あり」の版の指定1件を条件にする。解釈できなければ false。
func versionRange(v affectedVersion) (dataset.Range, bool) {
	var r dataset.Range
	ver := normalizeVersion(v.Version)
	lt, lte := normalizeVersion(v.LessThan), normalizeVersion(v.LessThanOrEqual)
	if len(v.Changes) > 0 {
		// 途中で修正された場合。修正が1回だけなら、その版より前が対象
		if len(v.Changes) != 1 || v.Changes[0].Status != "unaffected" {
			return r, false
		}
		// コミット番号で書かれた修正は版と比べられないので、上限の指定をそのまま使う
		if at := normalizeVersion(v.Changes[0].At); exactRE.MatchString(at) || (lt == "" && lte == "") {
			lt, lte = at, ""
		}
	}
	var upper string
	switch {
	case lt != "" && lt != "*":
		if _, next, ok := nextBranch(lt); ok {
			lt = next // "4.*" より前 = 系列4のすべて
		}
		r.VEE, upper = lt, lt
	case lte != "" && lte != "*":
		if _, next, ok := nextBranch(lte); ok {
			r.VEE, upper = next, next
		} else {
			r.VEI, upper = lte, lte
		}
	case lt == "*" || lte == "*":
		return r, false // 上限がないものは確定しない
	default:
		return versionText(ver)
	}
	hi, ok := match.ParseVersion(upper)
	if !ok {
		return dataset.Range{}, false
	}
	if blankStart(ver) || ver == lt {
		return r, true // "X より前" を {version: X, lessThan: X} と書く形(Google)を含む
	}
	if m := comparatorRE.FindStringSubmatch(ver); m != nil && (m[1] == ">=" || m[1] == ">") {
		if m[1] == ">=" {
			r.VSI = m[2]
		} else {
			r.VSE = m[2]
		}
		return r, true
	}
	if start, _, ok := nextBranch(ver); ok {
		ver = start // "8.1.*" から = 8.1 から
	}
	lo, ok := match.ParseVersion(ver)
	if !ok {
		// 下限が読めない（コミット番号など）。上限より前の版だけを判定不能にする
		r.Unknown = true
		return r, true
	}
	if match.Compare(lo, hi) > 0 {
		return dataset.Range{}, false
	}
	r.VSI = ver
	return r, true
}

// versionText は version 欄だけに書かれた条件（"< 1.2"、"1.2 and prior"、単一の版）を読む。
func versionText(s string) (dataset.Range, bool) {
	var r dataset.Range
	valid := func(x string) bool { _, ok := match.ParseVersion(x); return ok }
	if m := hyphenRE.FindStringSubmatch(s); m != nil {
		// "8.4.0-8.4.13"。ビルド番号と区別するため、空白がなければ先頭の数字の一致を求める
		a, b := strings.Split(m[1], "."), strings.Split(m[3], ".")
		lo, ok1 := match.ParseVersion(m[1])
		hi, ok2 := match.ParseVersion(m[3])
		if !ok1 || !ok2 || match.Compare(lo, hi) >= 0 || (m[2] == "" && (a[0] != b[0] || len(a) != len(b))) {
			return r, false
		}
		r.VSI, r.VEI = m[1], m[3]
		return r, true
	}
	if m := priorToRE.FindStringSubmatch(s); m != nil {
		r.VEE = strings.TrimRight(m[1], ".")
		return r, valid(r.VEE)
	}
	if m := andPriorRE.FindStringSubmatch(s); m != nil {
		r.VEI = m[1]
		return r, valid(r.VEI)
	}
	if exactRE.MatchString(s) {
		if blankStart(s) {
			return r, false
		}
		r.Ver = s
		return r, valid(s)
	}
	upper := false
	for _, p := range strings.Split(s, ",") {
		m := comparatorRE.FindStringSubmatch(strings.TrimSpace(p))
		if m == nil || !valid(m[2]) {
			return dataset.Range{}, false
		}
		var dst *string
		switch m[1] {
		case "<":
			dst, upper = &r.VEE, true
		case "<=":
			dst, upper = &r.VEI, true
		case ">=":
			dst = &r.VSI
		case ">":
			dst = &r.VSE
		case "=":
			dst, upper = &r.Ver, true
		}
		if *dst != "" {
			return dataset.Range{}, false
		}
		*dst = m[2]
	}
	// 上限がないもの、"=" と範囲の混在は確定しない
	if !upper || (r.Ver != "" && (r.VSI != "" || r.VSE != "" || r.VEI != "" || r.VEE != "")) {
		return dataset.Range{}, false
	}
	return r, true
}

// complement は影響のない区間の一覧から、影響を受ける区間を作る。
// 受け付けるのは「X 以降」(lessThanOrEqual "*") と「系列 N の X 以降」("N.*") だけ。
// branches が true（Mozilla）なら、長期サポート版向けに系列ごとの区間も返し、
// 「X 以降」がなく系列だけの場合は通常版の区間を返さない。
func complement(unaffected []affectedVersion, branches bool) (rel, esr []dataset.Range, ok bool) {
	type span struct {
		from, to string // to が空なら上限なし
		v        match.Version
	}
	var spans []span
	star := false
	for _, u := range unaffected {
		from := strings.TrimSpace(u.Version)
		v, valid := match.ParseVersion(from)
		if !valid {
			return nil, nil, false
		}
		lte, lt := u.LessThanOrEqual, u.LessThan
		switch {
		case lte == "*" || lt == "*":
			star = true
			spans = append(spans, span{from: from, v: v})
		default:
			start, next, isBranch := nextBranch(lte)
			if !isBranch {
				return nil, nil, false
			}
			spans = append(spans, span{from, next, v})
			if lo, ok := match.ParseVersion(start); branches && ok && match.Compare(lo, v) < 0 {
				esr = append(esr, dataset.Range{VSI: start, VEE: from})
			}
		}
	}
	if !star {
		return nil, esr, branches && len(esr) > 0
	}
	slices.SortFunc(spans, func(a, b span) int { return match.Compare(a.v, b.v) })
	prev := "0"
	prevV, _ := match.ParseVersion(prev)
	for _, s := range spans {
		if match.Compare(s.v, prevV) > 0 {
			r := dataset.Range{VEE: s.from}
			if prev != "0" {
				r.VSI = prev
			}
			rel = append(rel, r)
		}
		if s.to == "" {
			break
		}
		if to, ok := match.ParseVersion(s.to); ok && match.Compare(to, prevV) > 0 {
			prev, prevV = s.to, to
		}
	}
	return rel, esr, true
}

// compactName は比較用に英数字と + だけを残す。
func compactName(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '+':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		}
		return -1
	}, s)
}

// affectedExceptions は名前の一致だけでは対応づけられない製品。
// キーは affected 欄の製品名（括弧書きを除き compactName した形）、vendor はベンダー名に含まれる語。
var affectedExceptions = map[string]struct {
	vendor string
	keys   [][2]string
}{
	// "Microsoft Edge (Chromium-based)"。microsoft:edge は旧 EdgeHTML の項目
	"microsoftedge": {"microsoft", [][2]string{{"microsoft", "edge_chromium"}}},
	"node":          {"nodejs", [][2]string{{"nodejs", "node.js"}}},
	"cpython":       {"python", [][2]string{{"python", "python"}, {"python_software_foundation", "python"}}},
	"curl":          {"curl", [][2]string{{"haxx", "curl"}, {"curl", "curl"}, {"curl_project", "curl"}}},
}

// productIndex は CPE にある製品を、名前とキーで引けるようにしたもの。
type productIndex struct {
	byName map[string][][2]string
	exists map[[2]string]bool
}

func newProductIndex(keys [][2]string) productIndex {
	x := productIndex{map[string][][2]string{}, map[[2]string]bool{}}
	for _, k := range keys {
		x.exists[k] = true
		n := compactName(k[1])
		x.byName[n] = append(x.byName[n], k)
	}
	return x
}

func vendorMatches(cpeVendor, written string) bool {
	v := compactName(cpeVendor)
	if v == "" || written == "" {
		return false
	}
	return v == written || (len(v) >= 3 && len(written) >= 3 && (strings.Contains(v, written) || strings.Contains(written, v)))
}

// lookup は開発元の表記に対応する CPE の製品を返す。
// 値が true の製品は長期サポート版で、ESR の区間を使う。
func (x productIndex) lookup(vendor, product string) map[[2]string]bool {
	written := compactName(vendor)
	name := strings.TrimSpace(parenRE.ReplaceAllString(product, " "))
	names := []string{compactName(name)}
	// "Google Chrome" のように社名で始まる場合は、社名を除いた名前でも探す
	if w := strings.Fields(name); len(w) > 1 && compactName(w[0]) != "" && strings.Contains(written, compactName(w[0])) {
		names = append(names, compactName(strings.Join(w[1:], " ")))
	}
	out := map[[2]string]bool{}
	for _, n := range names {
		if e, ok := affectedExceptions[n]; ok && strings.Contains(written, e.vendor) {
			for _, k := range e.keys {
				if x.exists[k] {
					out[k] = false
				}
			}
			return out
		}
	}
	for _, n := range names {
		if n == "" {
			continue
		}
		for _, k := range x.byName[n] {
			if vendorMatches(k[0], written) {
				out[k] = false
				// Mozilla は長期サポート版の修正版を通常版の欄に並べる
				esr := [2]string{k[0], k[1] + "_esr"}
				if k[0] == "mozilla" && x.exists[esr] {
					out[esr] = true
				}
			}
		}
	}
	return out
}
