package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"homevuln/internal/dataset"
	"homevuln/internal/match"
)

// golden は、公開するデータで必ず成り立つべき判定。
type golden struct {
	Name      string       `json:"name"`
	Publisher string       `json:"publisher"`
	Version   string       `json:"version"`
	Status    match.Status `json:"status"`
	Products  []string     `json:"products"` // 空なら「製品を確定してはいけない」
	CVEs      []string     `json:"cves"`     // 影響ありに必ず含まれるCVE
}

// verifyMatching は rules/golden.json の判定が再現できることを確かめる。
// データや規則の変化で照合が壊れた場合は公開しない。
func verifyMatching(rulesDir string) func(*dataset.Core) error {
	return func(core *dataset.Core) error {
		b, err := os.ReadFile(filepath.Join(rulesDir, "golden.json"))
		if err != nil {
			return err
		}
		var cases []golden
		if err := json.Unmarshal(b, &cases); err != nil {
			return fmt.Errorf("golden.json: %w", err)
		}
		if len(cases) == 0 {
			return errors.New("golden.json が空です")
		}
		m := match.NewMatcher(core)
		var errs []error
		for _, c := range cases {
			r := m.Assess(match.App{Name: c.Name, Publisher: c.Publisher, Version: c.Version})
			fail := func(format string, args ...any) {
				errs = append(errs, fmt.Errorf("%s %s: "+format, append([]any{c.Name, c.Version}, args...)...))
			}
			if r.Status != c.Status {
				fail("判定が %s（期待 %s、理由 %s）", r.Status, c.Status, r.Reason)
			}
			if len(c.Products) == 0 && len(r.Products) > 0 {
				fail("製品を確定してはいけません: %v", r.Products)
			}
			for _, p := range c.Products {
				if !slices.Contains(r.Products, p) {
					fail("製品 %s がありません: %v", p, r.Products)
				}
			}
			for _, id := range c.CVEs {
				if !slices.ContainsFunc(r.Findings, func(f match.Finding) bool { return f.CVE == id }) {
					fail("%s が影響ありに含まれません", id)
				}
			}
		}
		return errors.Join(errs...)
	}
}
