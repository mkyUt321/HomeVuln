package build

import (
	"strings"
	"testing"
)

func feed(cves ...string) string {
	return `{"resultsPerPage":1,"totalResults":` + itoa(len(cves)) + `,"format":"NVD_CVE","vulnerabilities":[` + strings.Join(cves, ",") + `]}`
}

func itoa(n int) string { return string(rune('0' + n)) }

func cpeMatch(vulnerable bool, criteria, extra string) string {
	v := "false"
	if vulnerable {
		v = "true"
	}
	return `{"vulnerable":` + v + `,"criteria":"` + criteria + `"` + extra + `}`
}

func cveJSON(id, configs string) string {
	return `{"cve":{"id":"` + id + `","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"d"}],` +
		`"metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":5.0}},{"type":"Primary","cvssData":{"baseScore":8.1}}]},` +
		`"configurations":` + configs + `}}`
}

func parseOne(t *testing.T, configs string) Entry {
	t.Helper()
	var got []Entry
	if _, err := ParseNVD(strings.NewReader(feed(cveJSON("CVE-2025-1", configs))), func(e Entry) { got = append(got, e) }); err != nil {
		t.Fatal(err)
	}
	return got[0]
}

const app = "cpe:2.3:a:vendor:prod:*:*:*:*:*:*:*:*"

func andConfig(platform string) string {
	return `[{"operator":"AND","nodes":[{"operator":"OR","negate":false,"cpeMatch":[` + cpeMatch(true, app, `,"versionEndExcluding":"2.0"`) +
		`]},{"operator":"OR","negate":false,"cpeMatch":[` + cpeMatch(false, platform, "") + `]}]}]`
}

func TestPlatformConditions(t *testing.T) {
	cases := []struct {
		platform string
		ranges   int
		unknown  bool
	}{
		{"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*", 1, false},
		{"cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*", 0, false},
		{"cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*", 0, false},
		{"cpe:2.3:o:microsoft:windows_10_1507:-:*:*:*:*:*:*:*", 1, true},
		{"cpe:2.3:a:oracle:database:*:*:*:*:*:*:*:*", 1, true},
		{"cpe:2.3:h:acme:box:-:*:*:*:*:*:*:*", 1, true},
	}
	for _, c := range cases {
		e := parseOne(t, andConfig(c.platform))
		if len(e.Ranges) != c.ranges || (c.ranges > 0 && e.Ranges[0].R.Unknown != c.unknown) {
			t.Errorf("%s: ranges = %+v", c.platform, e.Ranges)
		}
		if !e.HasCPE || e.Score != 8.1 {
			t.Errorf("%s: %+v", c.platform, e)
		}
	}
}

func TestCPEFields(t *testing.T) {
	cfg := func(criteria string) string {
		return `[{"nodes":[{"operator":"OR","cpeMatch":[` + cpeMatch(true, criteria, "") + `]}]}]`
	}
	e := parseOne(t, cfg(`cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.0:*:*:*:*:*:*:*`))
	if len(e.Ranges) != 1 || e.Ranges[0].Product != "notepad++" || e.Ranges[0].R.Ver != "8.0" {
		t.Fatalf("%+v", e.Ranges)
	}
	if e := parseOne(t, cfg("cpe:2.3:a:v:p:1.0:*:*:*:*:android:*:*")); len(e.Ranges) != 0 {
		t.Errorf("Android向けは除く: %+v", e.Ranges)
	}
	if e := parseOne(t, cfg("cpe:2.3:a:v:p:1.0:rc1:*:*:*:*:*:*")); len(e.Ranges) != 0 {
		t.Errorf("rc版だけの条件は除く: %+v", e.Ranges)
	}
	if e := parseOne(t, cfg("cpe:2.3:a:v:p:1.0:*:*:*:esr:*:*:*")); e.Ranges[0].R.Edition != "esr" {
		t.Errorf("edition: %+v", e.Ranges)
	}
	if e := parseOne(t, cfg("cpe:2.3:o:v:firmware:1.0:*:*:*:*:*:*:*")); len(e.Ranges) != 0 || !e.HasCPE {
		t.Errorf("OSやファームウェアは照合対象外: %+v", e)
	}
}

func TestRejectedAndDisputedAreSkipped(t *testing.T) {
	data := feed(`{"cve":{"id":"CVE-1","vulnStatus":"Rejected"}}`,
		`{"cve":{"id":"CVE-2","vulnStatus":"Modified","cveTags":[{"tags":["disputed"]}]}}`)
	n := 0
	if total, err := ParseNVD(strings.NewReader(data), func(Entry) { n++ }); err != nil || total != 2 || n != 0 {
		t.Fatal(total, n, err)
	}
}

func TestTruncatedFeedFails(t *testing.T) {
	data := feed(cveJSON("CVE-2025-1", "[]"))
	if _, err := ParseNVD(strings.NewReader(data[:len(data)-20]), func(Entry) {}); err == nil {
		t.Fatal("途中で切れたフィードを受け付けた")
	}
}

const rdf = `<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/" xmlns:sec="http://jvn.jp/rss/mod_sec/3.0/">
<item rdf:about="x"><title>題名</title><description>説明</description>
<sec:identifier>JVNDB-2025-000001</sec:identifier>
<sec:references source="CVE" id="CVE-2025-1">x</sec:references>
<sec:references source="JVN" id="JVN#1">x</sec:references>
<sec:cpe version="2.2" vendor="グーグル" product="Google Chrome">cpe:/a:google:chrome</sec:cpe>
<sec:cpe version="2.2" vendor="x" product="y">cpe:/o:x:y</sec:cpe>
</item></rdf:RDF>`

func TestParseJVN(t *testing.T) {
	var got []JVNItem
	if _, err := ParseJVN(strings.NewReader(rdf), func(i JVNItem) { got = append(got, i) }); err != nil {
		t.Fatal(err)
	}
	it := got[0]
	if it.ID != "JVNDB-2025-000001" || it.Title != "題名" || it.Desc != "説明" || len(it.CVEs) != 1 || len(it.Products) != 1 {
		t.Fatalf("%+v", it)
	}
	if it.Products[0] != (JVNProduct{"google", "chrome", "グーグル Google Chrome"}) {
		t.Fatalf("%+v", it.Products[0])
	}
	if _, err := ParseJVN(strings.NewReader("<html>maintenance</html>"), func(JVNItem) {}); err == nil {
		t.Fatal("メンテナンス画面を受け付けた")
	}
}
