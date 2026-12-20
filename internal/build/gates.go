package build

import (
	"errors"
	"fmt"

	"homevuln/internal/dataset"
)

// Limits は品質ゲートの下限と上限。
type Limits struct {
	MinCVEs, MinProducts, MinKEV int
	MaxCoreUSize, MaxTextUSize   int64
}

// DefaultLimits は本番の値。
var DefaultLimits = Limits{MinCVEs: 200000, MinProducts: 20000, MinKEV: 1000,
	MaxCoreUSize: 200 << 20, MaxTextUSize: 300 << 20}

// CheckGates は公開してよいかを調べる。prev は前回の公開物（なければ nil）。
func CheckGates(prev *dataset.Manifest, cur *dataset.Manifest, kev int, lim Limits) error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	c := cur.Coverage
	if c.CVEs < lim.MinCVEs {
		fail("CVEが少なすぎます: %d < %d", c.CVEs, lim.MinCVEs)
	}
	if c.Products < lim.MinProducts {
		fail("製品が少なすぎます: %d < %d", c.Products, lim.MinProducts)
	}
	if kev < lim.MinKEV {
		fail("KEVが少なすぎます: %d < %d", kev, lim.MinKEV)
	}
	if cur.Core.USize > lim.MaxCoreUSize || cur.Text.USize > lim.MaxTextUSize {
		fail("サイズが大きすぎます: core=%d text=%d", cur.Core.USize, cur.Text.USize)
	}
	if prev != nil {
		p := prev.Coverage
		for year, n := range p.ByYear {
			if m := c.ByYear[year]; m*100 < n*95 {
				fail("%s年のCVEが5%%以上減りました: %d → %d", year, n, m)
			}
			if n >= 500 && c.ByYear[year] > 0 {
				before := float64(p.CPEByYear[year]) / float64(n)
				after := float64(c.CPEByYear[year]) / float64(c.ByYear[year])
				if after < before-0.10 {
					fail("%s年のCPE付与率が急に下がりました: %.0f%% → %.0f%%", year, before*100, after*100)
				}
			}
		}
		if c.Products*100 < p.Products*95 {
			fail("製品が5%%以上減りました: %d → %d", p.Products, c.Products)
		}
		if c.Ranges*100 < p.Ranges*95 {
			fail("版の条件が5%%以上減りました: %d → %d", p.Ranges, c.Ranges)
		}
	}
	return errors.Join(errs...)
}
