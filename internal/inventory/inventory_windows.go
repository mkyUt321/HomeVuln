// Package inventory はインストール済みソフトをレジストリから読む（管理者権限は不要）。
package inventory

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/windows/registry"

	"homevuln/internal/match"
)

const uninstall = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

var update = regexp.MustCompile(`(?i)\bKB\d{6,}\b`)

// entry はアンインストール情報1件分。
type entry struct {
	name, version, publisher, parent string
	system                           uint64
}

// Scan はインストール済みソフトを返す。
func Scan() ([]match.App, error) {
	var entries []entry
	opened := 0
	for _, src := range []struct {
		root registry.Key
		view uint32
	}{
		{registry.LOCAL_MACHINE, registry.WOW64_64KEY},
		{registry.LOCAL_MACHINE, registry.WOW64_32KEY},
		{registry.CURRENT_USER, 0},
	} {
		key, err := registry.OpenKey(src.root, uninstall, registry.READ|src.view)
		if err != nil {
			continue
		}
		opened++
		names, err := key.ReadSubKeyNames(-1)
		if err != nil {
			key.Close()
			continue
		}
		for _, n := range names {
			sub, err := registry.OpenKey(key, n, registry.QUERY_VALUE|src.view)
			if err != nil {
				continue
			}
			str := func(name string) string {
				v, _, err := sub.GetStringValue(name)
				if err != nil {
					return ""
				}
				return strings.TrimSpace(v)
			}
			system, _, _ := sub.GetIntegerValue("SystemComponent")
			entries = append(entries, entry{str("DisplayName"), str("DisplayVersion"), str("Publisher"), str("ParentKeyName"), system})
			sub.Close()
		}
		key.Close()
	}
	if opened == 0 {
		return nil, errors.New("インストール情報を読めません")
	}
	return filter(entries), nil
}

// filter は更新プログラムやシステム構成要素、重複を除いて名前順にする。
func filter(entries []entry) []match.App {
	seen := map[[2]string]bool{}
	var out []match.App
	for _, e := range entries {
		if e.name == "" || e.system == 1 || e.parent != "" || update.MatchString(e.name) {
			continue
		}
		k := [2]string{strings.ToLower(e.name), e.version}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, match.App{Name: clean(e.name), Version: clean(e.version), Publisher: clean(e.publisher)})
	}
	slices.SortStableFunc(out, func(a, b match.App) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return out
}

// clean は制御文字を除き、長すぎる値を切り詰める。
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return strings.TrimSpace(s)
}
