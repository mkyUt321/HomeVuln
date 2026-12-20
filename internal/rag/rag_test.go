package rag

import (
	"testing"

	"homevuln/internal/match"
)

func TestSelect(t *testing.T) {
	text := []byte("CVE-1\t一覧表示の不具合\nCVE-2\t軽微な表示崩れ\nCVE-3\t軽微な表示崩れ\n" +
		"CVE-4\t画面の色が違う\nCVE-5\t遠隔の攻撃者が任意のコードを実行する\nCVE-6\t文字の誤り\nCVE-9\t対象外\n")
	var f []match.Finding
	for _, id := range []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-6", "CVE-5"} {
		f = append(f, match.Finding{CVE: id})
	}
	f[0].JVN = "JVNDB-1"
	got := Select(text, "viewer", f)
	if len(got) != 4 || got[0].Ref != "JVNDB-1" || got[1].CVE != "CVE-2" || got[2].CVE != "CVE-5" {
		t.Fatalf("%+v", got)
	}
	for _, e := range got {
		if e.CVE == "CVE-3" || e.CVE == "CVE-9" {
			t.Fatalf("重複や対象外を含む: %+v", got)
		}
	}
}
