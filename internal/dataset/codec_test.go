package dataset

import (
	"bytes"
	"reflect"
	"testing"
)

func TestCoreRoundTrip(t *testing.T) {
	ranges := []Range{{CVE: 0, VSI: "1.0", VEE: "2.0"}, {CVE: 1, Ver: "-", Unknown: true}, {CVE: 1, Ver: "3.0", Edition: "esr"}}
	c := &Core{
		CVEs:  []CVE{{ID: "CVE-2025-0001", Score: 9.8, KEV: true, JVN: "JVNDB-2025-000001"}, {ID: "CVE-2025-0002"}},
		Rules: Rules{PublisherAliases: map[string][]string{"win rar": {"rarlab"}}},
	}
	p := Product{Vendor: "v", Name: "p", Alt: []string{"製品A", "製品B"}}
	p.SetRanges(ranges)
	c.Products = []Product{p, {Vendor: "v", Name: "empty"}}
	var buf, buf2 bytes.Buffer
	if err := c.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	got, err := DecodeCore(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.CVEs, c.CVEs) || !reflect.DeepEqual(got.Products[0].Ranges(), ranges) {
		t.Fatalf("round trip: %+v %+v", got.CVEs, got.Products[0].Ranges())
	}
	if !reflect.DeepEqual(got.Products[0].Alt, p.Alt) || got.Products[1].Ranges() != nil {
		t.Fatalf("products: %+v", got.Products)
	}
	got.Encode(&buf2)
	if !bytes.Equal(buf.Bytes(), buf2.Bytes()) {
		t.Fatal("再エンコードでバイト列が変わった")
	}
	for cut := 0; cut < buf.Len(); cut += 17 {
		if _, err := DecodeCore(buf.Bytes()[:cut]); err == nil {
			t.Fatalf("途中で切れたデータ(%d)を受け付けた", cut)
		}
	}
}

func TestText(t *testing.T) {
	var buf bytes.Buffer
	EncodeText(&buf, []string{"CVE-1", "CVE-2"}, map[string]string{"CVE-1": "一\n行目", "CVE-2": "二"})
	got := LookupText(buf.Bytes(), map[string]bool{"CVE-1": true})
	if !reflect.DeepEqual(got, map[string]string{"CVE-1": "一 行目"}) {
		t.Fatalf("got %q", got)
	}
}
