package report

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"homevuln/internal/dataset"
	"homevuln/internal/match"
)

func sample() *Report {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	m := &dataset.Manifest{CheckedAt: now.AddDate(0, 0, -20), GeneratedAt: now.AddDate(0, 0, -20),
		Coverage: dataset.Coverage{FirstYear: 2002, LastYear: 2026, CVEs: 10, NoCPE: 3}, Notices: []string{"notice"}}
	return New("HomeVuln test", now, m, []match.Result{
		{App: match.App{Name: "Calm", Version: "1"}, Status: match.Affected, Version: "1",
			Findings: []match.Finding{{CVE: "CVE-2025-1", Score: 9.8, Fixed: "2.0"}}},
		{App: match.App{Name: `<script>alert(1)</script>`, Version: "1"}, Status: match.Affected, Version: "1",
			Findings: []match.Finding{{CVE: "CVE-2025-2", Score: 5, KEV: true, Fixed: "3.0"}, {CVE: "CVE-2025-3", Score: 4}}},
		{App: match.App{Name: "Mystery", Publisher: `"><img src=x>`}, Status: match.Undetermined, Reason: match.ReasonNoCandidate},
		{App: match.App{Name: "Fine", Version: "9"}, Status: match.NotAffected, Version: "9"},
	})
}

func TestReport(t *testing.T) {
	r := sample()
	want := Summary{Detected: 4, Judged: 3, Affected: 2, NotAffected: 1, Undetermined: 1, KEVApps: 1}
	if r.Summary != want {
		t.Fatalf("%+v", r.Summary)
	}
	if r.Affected[0].KEVCount != 1 {
		t.Fatal("悪用が確認されたものが先頭でない")
	}
	if !strings.Contains(r.Affected[0].Action, "3.0") || !strings.Contains(r.Affected[0].Action, "分からない") {
		t.Errorf("action: %s", r.Affected[0].Action)
	}
	if r.Affected[1].Action != "2.0 以降に更新してください" {
		t.Errorf("action: %s", r.Affected[1].Action)
	}
	page, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	s := string(page)
	if strings.Contains(s, "<script>") || strings.Contains(s, "<img") {
		t.Fatal("エスケープされていない")
	}
	for _, need := range []string{"自動更新が 20 日間", "判定できなかったソフト", "Mystery", "CVE-2025-1", "保証するものではありません"} {
		if !strings.Contains(s, need) {
			t.Errorf("%q がない", need)
		}
	}
}

func TestSave(t *testing.T) {
	dir := t.TempDir()
	r := sample()
	h1, j1, err := r.Save(dir)
	if err != nil {
		t.Fatal(err)
	}
	h2, _, err := r.Save(dir)
	if err != nil || h1 == h2 {
		t.Fatal("上書きした", err)
	}
	b, err := os.ReadFile(j1)
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(b, &back); err != nil || back.Summary != r.Summary || len(back.Affected) != 2 {
		t.Fatal(err, back.Summary)
	}
}

// アルファ版にしかない修正は、更新先として案内しない。
func TestActionSkipsPrerelease(t *testing.T) {
	findings := func(fixed ...string) match.Result {
		var r match.Result
		for _, f := range fixed {
			r.Findings = append(r.Findings, match.Finding{CVE: "CVE-2026-0001", Fixed: f})
		}
		return r
	}
	for _, c := range []struct {
		fixed []string
		want  string
	}{
		{[]string{"3.14.7", "3.14.11"}, "3.14.11 以降に更新してください"},
		{[]string{"3.14.11", "3.16.0a3", "3.16.0"}, "3.14.11 以降の最新版に更新してください（修正版が分からないCVEもあります）"},
		{[]string{"3.16.0a3"}, "最新版に更新してください（修正版の番号はデータにありません。提供元の案内を確認してください）"},
	} {
		if got := newItem(findings(c.fixed...)).Action; got != c.want {
			t.Errorf("%v: %s", c.fixed, got)
		}
	}
}
