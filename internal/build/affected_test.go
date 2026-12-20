package build

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"homevuln/internal/dataset"
)

func affectedOf(t *testing.T, data string) []AffectedProduct {
	t.Helper()
	return parseAffected(json.RawMessage(`[{"source":"x","affectedData":[` + data + `]}]`))
}

func TestAffectedVersions(t *testing.T) {
	type rs = []dataset.Range
	for _, c := range []struct {
		name, data string
		want, esr  rs
	}{
		{"lessThan", `{"vendor":"v","product":"p","versions":[{"version":"1.0","lessThan":"1.5","status":"affected"}]}`,
			rs{{VSI: "1.0", VEE: "1.5"}}, nil},
		{"Google の形", `{"vendor":"Google","product":"Chrome","versions":[{"version":"158.0.8127.107","lessThan":"158.0.8127.107","status":"affected","versionType":"custom"}]}`,
			rs{{VEE: "158.0.8127.107"}}, nil},
		{"同じ版の lessThanOrEqual はその版だけ(curl)", `{"vendor":"curl","product":"curl","versions":[{"version":"8.22.0","lessThanOrEqual":"8.22.0","status":"affected"}]}`,
			rs{{VSI: "8.22.0", VEI: "8.22.0"}}, nil},
		{"0 から lessThanOrEqual", `{"vendor":"Adobe","product":"p","defaultStatus":"unaffected","versions":[{"version":"0","lessThanOrEqual":"26.1","status":"affected"},{"version":"26.2","status":"unaffected"}]}`,
			rs{{VEI: "26.1"}}, nil},
		{"系列の上限", `{"vendor":"v","product":"p","versions":[{"version":"4.0","lessThanOrEqual":"4.*","status":"affected"}]}`,
			rs{{VSI: "4.0", VEE: "5"}}, nil},
		{"途中で修正", `{"vendor":"v","product":"p","versions":[{"version":"5.0","lessThan":"*","status":"affected","changes":[{"at":"5.4.1","status":"unaffected"}]}]}`,
			rs{{VSI: "5.0", VEE: "5.4.1"}}, nil},
		{"Mozilla の系列", `{"vendor":"Mozilla","product":"Firefox","versions":[` +
			`{"version":"115.44","lessThanOrEqual":"115.*","status":"unaffected"},` +
			`{"version":"153.5","lessThanOrEqual":"153.*","status":"unaffected"},` +
			`{"version":"158","lessThanOrEqual":"*","status":"unaffected"}]}`,
			rs{{VEE: "115.44"}, {VSI: "116", VEE: "153.5"}, {VSI: "154", VEE: "158"}},
			rs{{VSI: "115", VEE: "115.44"}, {VSI: "153", VEE: "153.5"}}},
		{"Mozilla の通常版だけ", `{"vendor":"Mozilla","product":"Firefox","versions":[{"version":"158","lessThanOrEqual":"*","status":"unaffected"}]}`,
			rs{{VEE: "158"}}, nil},
		{"Mozilla の長期サポート版だけ", `{"vendor":"Mozilla","product":"Firefox","versions":[{"version":"115.44","lessThanOrEqual":"115.*","status":"unaffected"}]}`,
			nil, rs{{VSI: "115", VEE: "115.44"}}},
		{"比較の文字列", `{"vendor":"v","product":"p","versions":[{"version":">= 1.0, < 1.2","status":"affected"},{"version":"< 0.5","status":"affected"}]}`,
			rs{{VSI: "1.0", VEE: "1.2"}, {VEE: "0.5"}}, nil},
		{"記号の順の誤り", `{"vendor":"v","product":"p","versions":[{"version":"=<1.4.1.1029","status":"affected"}]}`,
			rs{{VEI: "1.4.1.1029"}}, nil},
		{"以前の版", `{"vendor":"v","product":"p","versions":[{"version":"1.020 and prior","status":"affected"},{"version":"prior to 2.0","status":"affected"}]}`,
			rs{{VEI: "1.020"}, {VEE: "2.0"}}, nil},
		{"単一の版", `{"vendor":"v","product":"p","versions":[{"version":"3.17","status":"affected"}]}`,
			rs{{Ver: "3.17"}}, nil},
		{"系列より前", `{"vendor":"v","product":"p","versions":[{"version":"4.0","lessThan":"4.*","status":"affected"}]}`,
			rs{{VSI: "4.0", VEE: "5"}}, nil},
		{"系列から", `{"vendor":"v","product":"p","versions":[{"version":"8.1.*","lessThan":"8.1.28","status":"affected"}]}`,
			rs{{VSI: "8.1", VEE: "8.1.28"}}, nil},
		{"ハイフンの範囲", `{"vendor":"v","product":"p","versions":[{"version":"8.4.0-8.4.13","status":"affected"},{"version":"v1.28.0 - v1.28.8","status":"affected"}]}`,
			rs{{VSI: "8.4.0", VEI: "8.4.13"}, {VSI: "1.28.0", VEI: "1.28.8"}}, nil},
		{"Git for Windows", `{"vendor":"v","product":"p","versions":[{"version":">= 2.44.0.windows.1, < 2.55.0.windows.3","status":"affected"}]}`,
			rs{{VSI: "2.44.0", VEE: "2.55.0.3"}}, nil},
		{"コミットで修正", `{"vendor":"v","product":"p","versions":[{"version":"0","lessThanOrEqual":"30.2","status":"affected","changes":[{"at":"commit c4e2","status":"unaffected"}]}]}`,
			rs{{VEI: "30.2"}}, nil},
		{"下限がコミット番号", `{"vendor":"v","product":"p","versions":[{"version":"a218cafe4d3b","lessThan":"8.0","status":"affected"}]}`,
			rs{{VEE: "8.0", Unknown: true}}, nil},
		{"既定が影響ありで区間の列挙", `{"vendor":"v","product":"p","defaultStatus":"affected","versions":[{"version":"8.1.0","lessThan":"8.1.28","status":"affected"}]}`,
			rs{{VSI: "8.1.0", VEE: "8.1.28"}, noVersion}, nil},
		// ここから下は推測しない
		{"ビルド番号はハイフンの範囲ではない", `{"vendor":"v","product":"p","versions":[{"version":"4.1.2-1.0.0","status":"affected"}]}`, rs{noVersion}, nil},
		{"上限なし", `{"vendor":"v","product":"p","versions":[{"version":"1.0","lessThan":"*","status":"affected"}]}`, rs{noVersion}, nil},
		{"下限だけ", `{"vendor":"v","product":"p","versions":[{"version":">= 1.0","status":"affected"}]}`, rs{noVersion}, nil},
		{"n/a", `{"vendor":"v","product":"p","versions":[{"version":"n/a","status":"affected"}]}`, rs{noVersion}, nil},
		{"all versions", `{"vendor":"v","product":"p","versions":[{"version":"all versions","status":"affected"}]}`, rs{noVersion}, nil},
		{"版の欄がない", `{"vendor":"v","product":"p"}`, rs{noVersion}, nil},
		{"Mozilla 以外の修正版の列挙", `{"vendor":"v","product":"p","versions":[{"version":"2.0","lessThanOrEqual":"*","status":"unaffected"}]}`, rs{noVersion}, nil},
		{"影響なしが既定", `{"vendor":"v","product":"p","defaultStatus":"unaffected"}`, nil, nil},
		{"git だけ", `{"vendor":"v","product":"p","versions":[{"version":"abc","lessThan":"def","versionType":"git","status":"affected"}]}`, nil, nil},
		{"ほかのOSだけ", `{"vendor":"v","product":"p","platforms":["Linux","MacOS"],"versions":[{"version":"1.0","status":"affected"}]}`, nil, nil},
		{"製品名がほかのOS", `{"vendor":"v","product":"p (for Android)","versions":[{"version":"1.0","status":"affected"}]}`, nil, nil},
	} {
		got := affectedOf(t, c.data)
		var rel, esr rs
		if len(got) > 0 {
			rel, esr = got[0].Ranges, got[0].ESR
		}
		if !reflect.DeepEqual(rel, c.want) || !reflect.DeepEqual(esr, c.esr) {
			t.Errorf("%s: ranges=%+v esr=%+v", c.name, rel, esr)
		}
	}
}

func TestProductLookup(t *testing.T) {
	x := newProductIndex([][2]string{{"google", "chrome"}, {"mozilla", "firefox"}, {"mozilla", "firefox_esr"},
		{"microsoft", "edge"}, {"microsoft", "edge_chromium"}, {"other", "chrome"}, {"haxx", "curl"}, {"adobe", "acrobat_reader"}})
	for _, c := range []struct {
		vendor, product string
		want            string
	}{
		{"Google", "Chrome", "google:chrome"},
		{"Google", "Google Chrome", "google:chrome"},
		{"Mozilla", "Firefox", "mozilla:firefox mozilla:firefox_esr(esr)"},
		{"Mozilla", "Firefox for iOS", ""},
		{"Microsoft", "Microsoft Edge (Chromium-based)", "microsoft:edge_chromium"},
		{"curl", "curl", "haxx:curl"},
		{"Adobe", "Acrobat Reader", "adobe:acrobat_reader"},
		{"Unrelated", "Chrome", ""},
	} {
		var got []string
		for k, esr := range x.lookup(c.vendor, c.product) {
			s := k[0] + ":" + k[1]
			if esr {
				s += "(esr)"
			}
			got = append(got, s)
		}
		if len(got) > 1 && got[0] > got[1] {
			got[0], got[1] = got[1], got[0]
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s / %s = %v", c.vendor, c.product, got)
		}
	}
}

// CPE のない CVE は、CPE にある製品にだけ加わり、残りは「照合できない」に数える。
func TestAssembleAffected(t *testing.T) {
	c := NewCollector()
	c.AddCVE(Entry{ID: "CVE-2025-0001", HasCPE: true,
		Ranges: []ProductRange{{Vendor: "google", Product: "chrome", R: dataset.Range{VEE: "100"}}}})
	c.AddCVE(Entry{ID: "CVE-2026-0002", Affected: []AffectedProduct{{Vendor: "Google", Product: "Chrome", Ranges: []dataset.Range{{VEE: "158"}}}}})
	c.AddCVE(Entry{ID: "CVE-2026-0003", Affected: []AffectedProduct{{Vendor: "Nobody", Product: "Unknown", Ranges: []dataset.Range{{VEE: "2"}}}}})
	core, ids, _, cov := c.Assemble(dataset.Rules{})
	if len(core.Products) != 1 || len(core.Products[0].Ranges()) != 2 {
		t.Fatalf("products=%+v", core.Products)
	}
	if strings.Join(ids, " ") != "CVE-2025-0001 CVE-2026-0002" || cov.NoCPE != 1 || cov.CVEs != 3 {
		t.Fatalf("ids=%v coverage=%+v", ids, cov)
	}
}
