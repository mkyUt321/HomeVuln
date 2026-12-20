package build

import (
	"encoding/xml"
	"errors"
	"io"
	"strings"
)

// JVNItem は JVN iPedia の1件。
type JVNItem struct {
	ID, Title, Desc string
	CVEs            []string
	Products        []JVNProduct
}

// JVNProduct は CPE と日本語の製品表記の対応。
type JVNProduct struct {
	Vendor, Product string // CPE
	Label           string // 例: "グーグル Google Chrome"
}

// ParseJVN は年次RDFを読み、item ごとに fn を呼ぶ。
func ParseJVN(r io.Reader, fn func(JVNItem)) (int, error) {
	dec := xml.NewDecoder(r)
	n := 0
	root := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !root {
				return n, errors.New("JVNのRDFではありません")
			}
			return n, nil
		}
		if err != nil {
			return n, err
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local == "RDF" {
			root = true
		}
		if start.Name.Local != "item" {
			continue
		}
		var x struct {
			Identifier string `xml:"identifier"`
			Title      string `xml:"title"`
			Desc       string `xml:"description"`
			Refs       []struct {
				Source string `xml:"source,attr"`
				ID     string `xml:"id,attr"`
			} `xml:"references"`
			CPEs []struct {
				Vendor  string `xml:"vendor,attr"`
				Product string `xml:"product,attr"`
				CPE     string `xml:",chardata"`
			} `xml:"cpe"`
		}
		if err := dec.DecodeElement(&x, &start); err != nil {
			return n, err
		}
		it := JVNItem{ID: strings.TrimSpace(x.Identifier), Title: strings.TrimSpace(x.Title), Desc: strings.TrimSpace(x.Desc)}
		for _, ref := range x.Refs {
			if ref.Source == "CVE" && strings.HasPrefix(ref.ID, "CVE-") {
				it.CVEs = append(it.CVEs, ref.ID)
			}
		}
		for _, c := range x.CPEs {
			// 形式: cpe:/a:vendor:product
			f := strings.Split(strings.TrimSpace(c.CPE), ":")
			if len(f) < 4 || f[0] != "cpe" || f[1] != "/a" {
				continue
			}
			it.Products = append(it.Products, JVNProduct{f[2], f[3], strings.TrimSpace(c.Vendor + " " + c.Product)})
		}
		n++
		fn(it)
	}
}
