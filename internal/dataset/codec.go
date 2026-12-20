package dataset

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// core の形式（UTF-8の行形式。JSONより小さく、製品ごとに遅延デコードできる）:
//
//	HVCORE 1
//	<Rules の JSON 1行>
//	C <件数>
//	<id>\t<score*10>\t<kev 0|1>\t<jvn>
//	P <件数>
//	<vendor>\t<product>\t<別名を0x1Fで連結>\t<範囲を ; で連結>
//
// 範囲は "cve,ver,vsi,vse,vei,vee,edition,unknown"（末尾の空欄は省略）。
const coreMagic = "HVCORE 1"

const altSep = "\x1f"

// Sanitize は区切り文字になる文字を含む値を無害化する。
func Sanitize(s string) string {
	if !strings.ContainsAny(s, "\t\n\r,;\x1f") {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch r {
		case '\t', '\n', '\r', 0x1f:
			return ' '
		case ',', ';':
			return '?'
		}
		return r
	}, s)
}

// EncodeRanges は範囲条件を行形式にする。
func EncodeRanges(rs []Range) []byte {
	var b bytes.Buffer
	for i, r := range rs {
		if i > 0 {
			b.WriteByte(';')
		}
		unk := ""
		if r.Unknown {
			unk = "1"
		}
		f := []string{strconv.Itoa(r.CVE), Sanitize(r.Ver), Sanitize(r.VSI), Sanitize(r.VSE),
			Sanitize(r.VEI), Sanitize(r.VEE), Sanitize(r.Edition), unk}
		n := len(f)
		for n > 1 && f[n-1] == "" {
			n--
		}
		b.WriteString(strings.Join(f[:n], ","))
	}
	return b.Bytes()
}

// SetRanges は製品の範囲条件を設定する（構築側で使う）。
func (p *Product) SetRanges(rs []Range) { p.ranges = EncodeRanges(rs) }

// Ranges は範囲条件を復元する。
func (p *Product) Ranges() []Range {
	if len(p.ranges) == 0 {
		return nil
	}
	rows := strings.Split(string(p.ranges), ";")
	out := make([]Range, 0, len(rows))
	for _, row := range rows {
		var f [8]string
		copy(f[:], strings.SplitN(row, ",", 8))
		n, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		out = append(out, Range{CVE: n, Ver: f[1], VSI: f[2], VSE: f[3], VEI: f[4], VEE: f[5], Edition: f[6], Unknown: f[7] == "1"})
	}
	return out
}

// Encode は Core を書き出す。同じ内容からは同じバイト列になる。
func (c *Core) Encode(w io.Writer) error {
	bw := bufio.NewWriterSize(w, 1<<20)
	rules, err := json.Marshal(c.Rules)
	if err != nil {
		return err
	}
	fmt.Fprintf(bw, "%s\n%s\nC %d\n", coreMagic, rules, len(c.CVEs))
	for _, v := range c.CVEs {
		kev := 0
		if v.KEV {
			kev = 1
		}
		fmt.Fprintf(bw, "%s\t%d\t%d\t%s\n", Sanitize(v.ID), int(v.Score*10+0.5), kev, Sanitize(v.JVN))
	}
	fmt.Fprintf(bw, "P %d\n", len(c.Products))
	for i := range c.Products {
		p := &c.Products[i]
		alt := make([]string, len(p.Alt))
		for j, a := range p.Alt {
			alt[j] = Sanitize(a)
		}
		fmt.Fprintf(bw, "%s\t%s\t%s\t", Sanitize(p.Vendor), Sanitize(p.Name), strings.Join(alt, altSep))
		bw.Write(p.ranges)
		bw.WriteByte('\n')
	}
	return bw.Flush()
}

type lineReader struct{ data []byte }

func (l *lineReader) next() ([]byte, error) {
	i := bytes.IndexByte(l.data, '\n')
	if i < 0 {
		return nil, errors.New("データが途中で切れています")
	}
	line := l.data[:i]
	l.data = l.data[i+1:]
	return line, nil
}

func (l *lineReader) count(prefix string) (int, error) {
	line, err := l.next()
	if err != nil {
		return 0, err
	}
	rest, ok := strings.CutPrefix(string(line), prefix+" ")
	if !ok {
		return 0, fmt.Errorf("区分 %s がありません", prefix)
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 || n > len(l.data) {
		return 0, fmt.Errorf("区分 %s の件数が不正です", prefix)
	}
	return n, nil
}

// DecodeCore は Encode の出力を読む。data は返した Core が参照し続ける。
func DecodeCore(data []byte) (*Core, error) {
	l := &lineReader{data}
	magic, err := l.next()
	if err != nil || string(magic) != coreMagic {
		return nil, errors.New("照合データの形式が対応していません")
	}
	c := &Core{}
	rules, err := l.next()
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(rules, &c.Rules); err != nil {
		return nil, fmt.Errorf("規則を読めません: %w", err)
	}
	n, err := l.count("C")
	if err != nil {
		return nil, err
	}
	c.CVEs = make([]CVE, n)
	for i := range c.CVEs {
		line, err := l.next()
		if err != nil {
			return nil, err
		}
		f := strings.Split(string(line), "\t")
		if len(f) != 4 {
			return nil, errors.New("CVEの行が不正です")
		}
		score, err := strconv.Atoi(f[1])
		if err != nil {
			return nil, errors.New("CVEの評価値が不正です")
		}
		c.CVEs[i] = CVE{ID: f[0], Score: float64(score) / 10, KEV: f[2] == "1", JVN: f[3]}
	}
	if n, err = l.count("P"); err != nil {
		return nil, err
	}
	c.Products = make([]Product, n)
	for i := range c.Products {
		line, err := l.next()
		if err != nil {
			return nil, err
		}
		f := bytes.SplitN(line, []byte{'\t'}, 4)
		if len(f) != 4 {
			return nil, errors.New("製品の行が不正です")
		}
		p := Product{Vendor: string(f[0]), Name: string(f[1]), ranges: f[3]}
		if len(f[2]) > 0 {
			p.Alt = strings.Split(string(f[2]), altSep)
		}
		c.Products[i] = p
	}
	return c, nil
}

// EncodeText は CVE ID → 根拠文 を1行ずつ書き出す（ids の順）。
func EncodeText(w io.Writer, ids []string, text map[string]string) error {
	bw := bufio.NewWriterSize(w, 1<<20)
	for _, id := range ids {
		if t := text[id]; t != "" {
			fmt.Fprintf(bw, "%s\t%s\n", Sanitize(id), strings.Map(oneLine, t))
		}
	}
	return bw.Flush()
}

func oneLine(r rune) rune {
	if r == '\t' || r == '\n' || r == '\r' {
		return ' '
	}
	return r
}

// LookupText は根拠文ファイルから、必要なCVEの文だけを取り出す。
func LookupText(data []byte, want map[string]bool) map[string]string {
	out := map[string]string{}
	l := &lineReader{data}
	for len(out) < len(want) {
		line, err := l.next()
		if err != nil {
			break
		}
		id, text, ok := bytes.Cut(line, []byte{'\t'})
		if ok && want[string(id)] {
			out[string(id)] = string(text)
		}
	}
	return out
}
