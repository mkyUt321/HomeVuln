package match

import (
	"cmp"
	"slices"

	"homevuln/internal/dataset"
	"homevuln/internal/ir"
)

// Status はソフト1件の判定。
type Status string

const (
	Affected     Status = "affected"     // 影響あり
	NotAffected  Status = "not_affected" // 収録データ上は該当なし
	Undetermined Status = "undetermined" // 判定不能
)

// Finding は影響があると判定したCVE。
type Finding struct {
	CVE   string  `json:"cve"`
	Score float64 `json:"cvss"`
	KEV   bool    `json:"kev"`
	JVN   string  `json:"jvn,omitempty"`
	Fixed string  `json:"fixed,omitempty"` // この版より前が対象（修正版の目安）
}

// Result はソフト1件の診断結果。
type Result struct {
	App        App       `json:"app"`
	Status     Status    `json:"status"`
	Reason     Reason    `json:"reason,omitempty"`
	Products   []string  `json:"products,omitempty"`
	Version    string    `json:"version_used,omitempty"`
	Findings   []Finding `json:"findings,omitempty"`
	Unknown    int       `json:"unknown_cves,omitempty"` // 判定できなかったCVE数
	UnknownKEV int       `json:"unknown_kev,omitempty"`
}

// staleYears 年以上前のCVEは古いとみなす。版の指定がまったくなければ確定せず、
// 判定できなくても（悪用確認がなければ）該当なしを妨げない。
const staleYears = 5

func allVersions(r dataset.Range) bool {
	return r.Ver == "" && r.VSI == "" && r.VSE == "" && r.VEI == "" && r.VEE == ""
}

// Assess は製品を同定し、版を照合する。
func (m *Matcher) Assess(a App) Result {
	id := m.Identify(a)
	res := Result{App: a, Status: Undetermined, Reason: id.Reason}
	if id.Reason != ReasonNone {
		return res
	}
	for _, i := range id.Products {
		res.Products = append(res.Products, m.core.Products[i].Key())
	}
	installed, ok := ParseVersion(id.Version)
	if !ok || installed.Pre {
		res.Reason = ReasonVersion
		return res
	}
	res.Version = id.Version
	nameWords := ir.RawWords(a.Name)

	type state struct {
		verdict   Verdict
		fixed     string
		condition bool
	}
	states := map[int]*state{}
	for _, i := range id.Products {
		for _, r := range m.core.Products[i].Ranges() {
			if r.CVE < 0 || r.CVE >= len(m.core.CVEs) {
				continue
			}
			s := states[r.CVE]
			if s == nil {
				s = &state{}
				states[r.CVE] = s
			}
			v := evalRange(installed, r, nameWords)
			// 版の指定がまったくない古い項目は、当時の版を指していた可能性が高いので確定しない
			if v == Yes && allVersions(r) && cveYear(m.core.CVEs[r.CVE].ID) <= m.newest-staleYears {
				v = Unknown
			}
			if v > s.verdict {
				s.verdict = v
			}
			if v == Unknown && (r.Unknown || r.Edition != "") {
				s.condition = true
			}
			if v == Yes && r.VEE != "" {
				if old, ok := ParseVersion(s.fixed); !ok {
					s.fixed = r.VEE
				} else if now, ok := ParseVersion(r.VEE); ok && Compare(now, old) > 0 {
					s.fixed = r.VEE
				}
			}
		}
	}
	// 古いCVEの「判定できない」は件数を示すだけにして、該当なしを妨げない。
	// 新しいCVEか、悪用が確認されたCVEが判定できないときは、該当なしと言わない。
	condition, blocking := 0, 0
	for i, s := range states {
		c := m.core.CVEs[i]
		switch s.verdict {
		case Yes:
			res.Findings = append(res.Findings, Finding{CVE: c.ID, Score: c.Score, KEV: c.KEV, JVN: c.JVN, Fixed: s.fixed})
		case Unknown:
			res.Unknown++
			if c.KEV {
				res.UnknownKEV++
			}
			if c.KEV || cveYear(c.ID) > m.newest-staleYears {
				blocking++
			}
			if s.condition {
				condition++
			}
		}
	}
	SortFindings(res.Findings)
	switch {
	case len(res.Findings) > 0:
		res.Status = Affected
	case blocking > 0:
		res.Reason = ReasonNoRange
		if condition*2 > res.Unknown {
			res.Reason = ReasonCondition
		}
	default:
		res.Status = NotAffected
	}
	return res
}

// SortFindings は悪用が確認されたもの、深刻度、新しい番号の順に並べる。
func SortFindings(f []Finding) {
	slices.SortFunc(f, func(a, b Finding) int {
		kev := func(v bool) int {
			if v {
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(kev(a.KEV), kev(b.KEV)), cmp.Compare(b.Score, a.Score),
			cmp.Compare(len(b.CVE), len(a.CVE)), cmp.Compare(b.CVE, a.CVE))
	})
}
