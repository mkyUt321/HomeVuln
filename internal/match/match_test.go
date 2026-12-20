package match

import (
	"testing"

	"homevuln/internal/dataset"
)

func version(t *testing.T, s string) Version {
	t.Helper()
	v, ok := ParseVersion(s)
	if !ok {
		t.Fatalf("版を解釈できない: %q", s)
	}
	return v
}

func TestVersionCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0.0", 0}, {"24.09", "24.9", 0}, {"2.10", "2.9", 1}, {"9.6p1", "9.6", 1}, {"9.6p1", "9.7", -1},
		{"1.1.1a", "1.1.1", 1}, {"1.1.1", "1.1.1a", -1}, {"1.1.1w", "1.1.1a", 1}, {"v3.0", "3.0", 0},
		{"6.5.0 (12345)", "6.5.0", 0}, {"25.001.20000", "25.1.20000", 0},
	}
	for _, c := range cases {
		if got := Compare(version(t, c.a), version(t, c.b)); got != c.want {
			t.Errorf("Compare(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	for _, s := range []string{"", "latest", "windows", "-", "2.50.0.windows.1", "x1.0"} {
		if _, ok := ParseVersion(s); ok {
			t.Errorf("%q を解釈してしまった", s)
		}
	}
	for _, s := range []string{"2.0-rc1", "3.0a1", "3.0b2", "1.0.0-beta"} {
		if v := version(t, s); !v.Pre {
			t.Errorf("%q は正式版でない", s)
		}
	}
}

func TestEvalVersion(t *testing.T) {
	cases := []struct {
		installed string
		r         dataset.Range
		want      Verdict
	}{
		{"1.5", dataset.Range{VEE: "2.0"}, Yes},
		{"2.0", dataset.Range{VEE: "2.0"}, No},
		{"2.0", dataset.Range{VEI: "2.0"}, Yes},
		{"1.0", dataset.Range{VSE: "1.0", VEE: "2.0"}, No},
		{"1.0", dataset.Range{VSI: "1.0", VEE: "2.0"}, Yes},
		{"1.0", dataset.Range{}, Yes},
		{"1.0", dataset.Range{Ver: "-"}, Unknown},
		{"1.0", dataset.Range{Ver: "1.0"}, Yes},
		{"1.1", dataset.Range{Ver: "1.0"}, No},
		{"16.0.19000", dataset.Range{VEE: "2308"}, Unknown}, // 桁の体系が違う
		{"1.5", dataset.Range{VEE: "??"}, Unknown},
		{"2.0", dataset.Range{VEE: "2.0-rc1"}, Unknown},
		{"2.1", dataset.Range{VEE: "2.0-rc1"}, No},
		{"1.9", dataset.Range{VEE: "2.0-rc1"}, Yes},
	}
	for _, c := range cases {
		if got := evalVersion(version(t, c.installed), c.r); got != c.want {
			t.Errorf("%s %+v = %d, want %d", c.installed, c.r, got, c.want)
		}
	}
}

type prod struct {
	key    string
	alt    []string
	ranges []dataset.Range
}

func testCore(ncves int, rules dataset.Rules, prods ...prod) *dataset.Core {
	c := &dataset.Core{Rules: rules}
	for i := 0; i < ncves; i++ {
		c.CVEs = append(c.CVEs, dataset.CVE{ID: "CVE-2025-000" + string(rune('1'+i)), Score: float64(5 + i)})
	}
	for _, p := range prods {
		vendor, name := p.key, ""
		for i := range p.key {
			if p.key[i] == ':' {
				vendor, name = p.key[:i], p.key[i+1:]
				break
			}
		}
		d := dataset.Product{Vendor: vendor, Name: name, Alt: p.alt}
		d.SetRanges(p.ranges)
		c.Products = append(c.Products, d)
	}
	return c
}

var any1 = []dataset.Range{{CVE: 0, VEE: "999"}}

func testMatcher() *Matcher {
	rules := dataset.Rules{
		PublisherAliases: map[string][]string{"win.rar GmbH": {"rarlab"}, "Igor Pavlov": {"7-zip"}},
		Overrides: []dataset.Override{
			{ID: "python", Name: `^Python (\d+\.\d+\.\d+)\S*( \((64|32)-bit\))?$`, Publisher: `python software foundation`,
				Products: []string{"python:python"}, VersionFromName: `^Python (\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?)`},
			{ID: "no-launcher", Name: `^Python Launcher`, Reject: true},
		},
	}
	var prods []prod
	for _, k := range []string{"python:python", "google:chrome", "mozilla:firefox", "mozilla:firefox_esr", "7-zip:7-zip",
		"rarlab:winrar", "notepad-plus-plus:notepad++", "microsoft:onedrive", "microsoft:visual_studio_code", "nodejs:node.js",
		"videolan:vlc_media_player", "zoom:workplace", "zoom:zoom", "git-scm:git", "git:git", "console:console", "docker:docker", "docker:desktop"} {
		prods = append(prods, prod{key: k, ranges: any1})
	}
	return NewMatcher(testCore(1, rules, prods...))
}

func TestIdentify(t *testing.T) {
	m := testMatcher()
	accept := []struct {
		name, publisher string
		want            []string
	}{
		{"Google Chrome", "Google LLC", []string{"google:chrome"}},
		{"Mozilla Firefox (x64 ja)", "Mozilla", []string{"mozilla:firefox"}},
		{"7-Zip 24.09 (x64)", "Igor Pavlov", []string{"7-zip:7-zip"}},
		{"WinRAR 7.11 (64-bit)", "win.rar GmbH", []string{"rarlab:winrar"}},
		{"Notepad++ (64-bit x64)", "Notepad++ Team", []string{"notepad-plus-plus:notepad++"}},
		{"Microsoft OneDrive", "Microsoft Corporation", []string{"microsoft:onedrive"}},
		{"Microsoft Visual Studio Code (User)", "Microsoft Corporation", []string{"microsoft:visual_studio_code"}},
		{"Node.js", "Node.js Foundation", []string{"nodejs:node.js"}},
		{"VLC media player", "VideoLAN", []string{"videolan:vlc_media_player"}},
		{"Zoom Workplace (64-bit)", "Zoom Communications, Inc.", []string{"zoom:workplace"}},
		{"Git", "The Git Development Community", []string{"git:git"}},
	}
	for _, c := range accept {
		id := m.Identify(App{Name: c.name, Publisher: c.publisher, Version: "1.0"})
		var got []string
		for _, i := range id.Products {
			got = append(got, m.core.Products[i].Key())
		}
		if len(got) != len(c.want) || (len(got) > 0 && got[0] != c.want[0]) {
			t.Errorf("%s: %v (%s), want %v\n%+v", c.name, got, id.Reason, c.want, m.Candidates(App{Name: c.name, Publisher: c.publisher}, 5))
		}
	}
	reject := [][2]string{
		{"Python Launcher", "Python Software Foundation"}, // 旧構成の誤同定
		{"Python Manager", "Python Software Foundation"},
		{"Google Chrome Remote Desktop Host", "Google LLC"},
		{"Mozilla Maintenance Service", "Mozilla"},
		{"Google Chrome", "Evil Corp"},
		{"Google Chrome", ""},
		{"Some Console", "Someone"},
		{"Docker Desktop Extension", "Docker Inc."},
		{"NVIDIA Graphics Driver", "NVIDIA Corporation"},
	}
	for _, c := range reject {
		if id := m.Identify(App{Name: c[0], Publisher: c[1], Version: "1.0"}); id.Reason == ReasonNone {
			t.Errorf("%s を同定してしまった: %+v", c[0], id)
		}
	}
}

func TestAssess(t *testing.T) {
	ranges := []dataset.Range{
		{CVE: 0, VSI: "1.0", VEE: "1.5"}, {CVE: 0, VSI: "2.0", VEE: "2.3"}, // 分岐した版
		{CVE: 1, Ver: "-"},                  // 版の情報なし
		{CVE: 2, VEE: "3.0", Unknown: true}, // 適用条件を評価できない
	}
	core := testCore(3, dataset.Rules{}, prod{key: "acme:viewer", ranges: ranges})
	core.CVEs[1].KEV = true
	m := NewMatcher(core)
	app := func(v string) App { return App{Name: "Acme Viewer", Publisher: "Acme Inc.", Version: v} }

	r := m.Assess(app("2.1"))
	if r.Status != Affected || len(r.Findings) != 1 || r.Findings[0].Fixed != "2.3" {
		t.Fatalf("分岐した版の修正版: %+v", r)
	}
	if r.Unknown != 2 || r.UnknownKEV != 1 {
		t.Fatalf("unknownは別に数える: %+v", r)
	}
	r = m.Assess(app("5.0"))
	if r.Status != Undetermined || r.Reason != ReasonNoRange || len(r.Findings) != 0 {
		t.Fatalf("範囲情報がないCVEがある: %+v", r)
	}
	for _, v := range []string{"", "2.0-rc1", "unknown"} {
		if r := m.Assess(app(v)); r.Status != Undetermined || r.Reason != ReasonVersion {
			t.Errorf("版 %q: %+v", v, r)
		}
	}
	if r := m.Assess(App{Name: "Other Tool", Publisher: "Acme Inc.", Version: "1.0"}); r.Reason != ReasonNoCandidate {
		t.Errorf("候補なし: %+v", r)
	}
	clean := NewMatcher(testCore(1, dataset.Rules{}, prod{key: "acme:viewer", ranges: []dataset.Range{{VEE: "2.0"}}}))
	if r := clean.Assess(app("2.0")); r.Status != NotAffected {
		t.Errorf("該当なし: %+v", r)
	}
}

func TestOverrideVersionFromName(t *testing.T) {
	m := testMatcher()
	id := m.Identify(App{Name: "Python 3.14.0 (64-bit)", Publisher: "Python Software Foundation", Version: "3.14.150.0"})
	if id.Version != "3.14.0" || len(id.Products) != 1 {
		t.Fatalf("%+v", id)
	}
}

func TestPublisherAndName(t *testing.T) {
	any2 := []dataset.Range{{VEE: "999"}}
	m := NewMatcher(testCore(1, dataset.Rules{},
		prod{key: "teamviewer:teamviewer", ranges: any2}, prod{key: "audacityteam:audacity", ranges: any2},
		prod{key: "git:git", ranges: any2}, prod{key: "git-it_project:git-it", ranges: any2}))
	for _, c := range []struct{ name, publisher, want string }{
		{"TeamViewer", "TeamViewer", "teamviewer:teamviewer"}, // team を語尾として除かない
		{"Audacity 3.6.0", "Audacity Team", "audacityteam:audacity"},
		{"Git", "The Git Development Community", "git:git"}, // git-it と混ざらない
	} {
		r := m.Assess(App{Name: c.name, Publisher: c.publisher, Version: "1.0"})
		if len(r.Products) != 1 || r.Products[0] != c.want {
			t.Errorf("%s: %v (%s), want %s", c.name, r.Products, r.Reason, c.want)
		}
	}
}

func TestOldEntries(t *testing.T) {
	app := App{Name: "Acme Viewer", Publisher: "Acme Inc.", Version: "5.0"}
	assess := func(oldKEV bool, r dataset.Range) Result {
		core := testCore(2, dataset.Rules{}, prod{key: "acme:viewer", ranges: []dataset.Range{r}})
		core.CVEs[0] = dataset.CVE{ID: "CVE-2012-0001", KEV: oldKEV}
		core.CVEs[1].ID = "CVE-2026-0002"
		return NewMatcher(core).Assess(app)
	}
	// 版の指定がまったくない古いCVEは確定しない
	if r := assess(false, dataset.Range{}); r.Status != NotAffected || r.Unknown != 1 {
		t.Errorf("古い全版: %+v", r)
	}
	if r := assess(false, dataset.Range{CVE: 1}); r.Status != Affected {
		t.Errorf("新しい全版: %+v", r)
	}
	// 悪用が確認されたCVEや新しいCVEが判定できないときは、該当なしと言わない
	if r := assess(true, dataset.Range{Ver: "-"}); r.Status != Undetermined || r.UnknownKEV != 1 {
		t.Errorf("古いKEV: %+v", r)
	}
	if r := assess(false, dataset.Range{CVE: 1, Ver: "-"}); r.Status != Undetermined {
		t.Errorf("新しい版情報なし: %+v", r)
	}
}
