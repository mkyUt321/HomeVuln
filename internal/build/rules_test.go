package build

import "testing"

// 同梱する規則が読み込めて、正規表現が正しいことを確かめる。
func TestShippedRules(t *testing.T) {
	r, err := LoadRules("../../rules")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Overrides) == 0 || len(r.PublisherAliases) == 0 {
		t.Fatal("規則が空です")
	}
}
