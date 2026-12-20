package build

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"homevuln/internal/dataset"
)

// LoadRules は rules/aliases.json と rules/overrides.json を読んで検査する。
func LoadRules(dir string) (dataset.Rules, error) {
	var r dataset.Rules
	for name, dst := range map[string]any{"aliases.json": &r.PublisherAliases, "overrides.json": &r.Overrides} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return r, err
		}
		if err := json.Unmarshal(b, dst); err != nil {
			return r, fmt.Errorf("%s: %w", name, err)
		}
	}
	return r, CheckRules(r)
}

// CheckRules は規則の誤りを調べる。
func CheckRules(r dataset.Rules) error {
	var errs []error
	seen := map[string]bool{}
	for _, o := range r.Overrides {
		if o.ID == "" || seen[o.ID] {
			errs = append(errs, fmt.Errorf("規則のidが空か重複しています: %q", o.ID))
		}
		seen[o.ID] = true
		if o.Name == "" || o.Reject == (len(o.Products) > 0) {
			errs = append(errs, fmt.Errorf("%s: name と、products か reject のどちらか一方が必要です", o.ID))
		}
		for _, p := range []string{o.Name, o.Publisher, o.VersionFromName, o.VersionStrip} {
			if _, err := regexp.Compile(p); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", o.ID, err))
			}
		}
	}
	return errors.Join(errs...)
}
