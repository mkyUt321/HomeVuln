package build

import (
	"cmp"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"homevuln/internal/dataset"
)

// Collector は各データ源の内容を集めて、配布する形に組み立てる。
type Collector struct {
	cves  map[string]*Entry
	jvn   map[string]jvnText // CVE → 日本語の根拠文
	names map[string]map[string]bool
	kev   map[string]bool
	years map[string]int
	cpeYr map[string]int
}

type jvnText struct{ id, text string }

// NewCollector は空の Collector。
func NewCollector() *Collector {
	return &Collector{cves: map[string]*Entry{}, jvn: map[string]jvnText{}, names: map[string]map[string]bool{},
		kev: map[string]bool{}, years: map[string]int{}, cpeYr: map[string]int{}}
}

// AddCVE は NVD の1件を追加する。
func (c *Collector) AddCVE(e Entry) {
	if _, dup := c.cves[e.ID]; dup {
		return
	}
	if parts := strings.Split(e.ID, "-"); len(parts) == 3 {
		c.years[parts[1]]++
		if e.HasCPE {
			c.cpeYr[parts[1]]++
		}
	}
	c.cves[e.ID] = &e
}

// AddKEV は悪用が確認されたCVEを登録する。
func (c *Collector) AddKEV(id string) { c.kev[id] = true }

func hasJapanese(s string) bool {
	for _, r := range s {
		if unicode.In(r, unicode.Hiragana, unicode.Katakana, unicode.Han) {
			return true
		}
	}
	return false
}

// AddJVN は JVN の1件を追加する。同じCVEに複数あれば、番号の小さいものを使う。
func (c *Collector) AddJVN(it JVNItem) {
	text := truncate(it.Title+" "+it.Desc, textRunes)
	for _, id := range it.CVEs {
		if cur, ok := c.jvn[id]; !ok || it.ID < cur.id {
			c.jvn[id] = jvnText{it.ID, text}
		}
	}
	for _, p := range it.Products {
		if !hasJapanese(p.Label) {
			continue
		}
		key := p.Vendor + ":" + p.Product
		if c.names[key] == nil {
			c.names[key] = map[string]bool{}
		}
		c.names[key][p.Label] = true
	}
}

// maxAlt は製品ごとに持つ別名の上限。
const maxAlt = 3

// Assemble は照合データと根拠文を作る。同じ入力からは同じ結果になる。
func (c *Collector) Assemble(rules dataset.Rules) (*dataset.Core, []string, map[string]string, dataset.Coverage) {
	type row struct {
		cve string
		r   dataset.Range
	}
	products := map[[2]string][]row{}
	used := map[string]bool{}
	for id, e := range c.cves {
		for _, pr := range e.Ranges {
			k := [2]string{pr.Vendor, pr.Product}
			products[k] = append(products[k], row{id, pr.R})
			used[id] = true
		}
	}
	// CPE のない CVE は、開発元の欄を CPE にある製品へ対応づける
	byName := newProductIndex(slices.SortedFunc(maps.Keys(products), compareKey))
	noCPE := 0
	for id, e := range c.cves {
		if e.HasCPE {
			continue
		}
		added := map[[2]string]map[dataset.Range]bool{}
		for _, a := range e.Affected {
			for k, esr := range byName.lookup(a.Vendor, a.Product) {
				rs := a.Ranges
				if esr {
					rs = a.ESR
				}
				for _, r := range rs {
					if added[k] == nil {
						added[k] = map[dataset.Range]bool{}
					}
					if !added[k][r] {
						added[k][r] = true
						products[k] = append(products[k], row{id, r})
						used[id] = true
					}
				}
			}
		}
		if !used[id] {
			noCPE++
		}
	}
	ids := slices.Sorted(maps.Keys(used))

	core := &dataset.Core{Rules: rules, CVEs: make([]dataset.CVE, len(ids))}
	index := make(map[string]int, len(ids))
	text := make(map[string]string, len(ids))
	for i, id := range ids {
		index[id] = i
		e := c.cves[id]
		v := dataset.CVE{ID: id, Score: e.Score, KEV: c.kev[id]}
		text[id] = e.Desc
		if j, ok := c.jvn[id]; ok {
			v.JVN = j.id
			text[id] = j.text
		}
		core.CVEs[i] = v
	}

	ranges := 0
	for _, k := range slices.SortedFunc(maps.Keys(products), compareKey) {
		rows := products[k]
		rs := make([]dataset.Range, len(rows))
		for i, w := range rows {
			rs[i] = w.r
			rs[i].CVE = index[w.cve]
		}
		slices.SortFunc(rs, compareRange)
		p := dataset.Product{Vendor: k[0], Name: k[1]}
		alt := slices.Sorted(maps.Keys(c.names[k[0]+":"+k[1]]))
		if len(alt) > maxAlt {
			alt = alt[:maxAlt]
		}
		p.Alt = alt
		p.SetRanges(rs)
		ranges += len(rs)
		core.Products = append(core.Products, p)
	}

	cov := dataset.Coverage{CVEs: len(c.cves), NoCPE: noCPE, Products: len(core.Products), Ranges: ranges,
		ByYear: c.years, CPEByYear: c.cpeYr}
	for y := range c.years {
		n, _ := strconv.Atoi(y)
		if cov.FirstYear == 0 || n < cov.FirstYear {
			cov.FirstYear = n
		}
		cov.LastYear = max(cov.LastYear, n)
	}
	return core, ids, text, cov
}

func compareKey(a, b [2]string) int {
	return cmp.Or(cmp.Compare(a[0], b[0]), cmp.Compare(a[1], b[1]))
}

func compareRange(a, b dataset.Range) int {
	unk := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	return cmp.Or(cmp.Compare(a.CVE, b.CVE), cmp.Compare(a.Ver, b.Ver), cmp.Compare(a.VSI, b.VSI),
		cmp.Compare(a.VSE, b.VSE), cmp.Compare(a.VEI, b.VEI), cmp.Compare(a.VEE, b.VEE),
		cmp.Compare(a.Edition, b.Edition), cmp.Compare(unk(a.Unknown), unk(b.Unknown)))
}
