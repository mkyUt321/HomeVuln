package match

import (
	"slices"

	"homevuln/internal/dataset"
)

// Verdict は版の条件1件、または CVE 1件に対する判定。
type Verdict int

const (
	No      Verdict = iota // 当てはまらない
	Unknown                // 判定できない
	Yes                    // 当てはまる
)

// evalVersion は版の範囲だけを評価する。
func evalVersion(installed Version, r dataset.Range) Verdict {
	bounded := r.VSI != "" || r.VSE != "" || r.VEI != "" || r.VEE != ""
	if !bounded {
		switch r.Ver {
		case "": // 全部の版が対象
			return Yes
		case "-": // 版の情報がない
			return Unknown
		}
		b, ok := ParseVersion(r.Ver)
		if !ok || !sameScheme(installed, b) {
			return Unknown
		}
		if b.Pre {
			if Compare(installed, release(b)) == 0 {
				return Unknown
			}
			return No
		}
		if Compare(installed, b) == 0 {
			return Yes
		}
		return No
	}
	result := Yes
	for _, c := range []struct {
		bound string
		ok    func(int) bool
	}{
		{r.VSI, func(c int) bool { return c >= 0 }},
		{r.VSE, func(c int) bool { return c > 0 }},
		{r.VEI, func(c int) bool { return c <= 0 }},
		{r.VEE, func(c int) bool { return c < 0 }},
	} {
		if c.bound == "" {
			continue
		}
		b, ok := ParseVersion(c.bound)
		if !ok || !sameScheme(installed, b) {
			result = Unknown
			continue
		}
		if b.Pre {
			if Compare(installed, release(b)) == 0 {
				result = Unknown
				continue
			}
			b = release(b)
		}
		if !c.ok(Compare(installed, b)) {
			return No
		}
	}
	return result
}

// evalRange は適用条件とエディションも含めて評価する。nameWords は表示名の語。
func evalRange(installed Version, r dataset.Range, nameWords []string) Verdict {
	v := evalVersion(installed, r)
	if v == No {
		return No
	}
	if r.Edition != "" && !slices.Contains(nameWords, r.Edition) {
		if r.Edition == "esr" || r.Edition == "lts" {
			return No // 長期サポート版だけの条件
		}
		return Unknown
	}
	if r.Unknown {
		return Unknown
	}
	return v
}
