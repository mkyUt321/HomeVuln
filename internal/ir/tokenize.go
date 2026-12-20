// Package ir は自作の転置インデックスとBM25、およびトークナイザ。外部の検索ライブラリは使わない。
package ir

import (
	"slices"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

var stop = map[string]bool{
	"the": true, "a": true, "an": true, "of": true, "to": true, "in": true, "and": true, "or": true, "is": true,
	"are": true, "for": true, "on": true, "by": true, "with": true, "as": true, "at": true, "be": true,
	"this": true, "that": true, "it": true, "from": true, "can": true, "may": true, "which": true, "via": true,
}

func isASCIIAlnum(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

// Normalize は表記揺れの吸収（NFKC、バックスラッシュ除去、"++" の語化）。
func Normalize(s string) string {
	s = norm.NFKC.String(s)
	s = strings.ReplaceAll(s, `\`, "")
	return strings.ReplaceAll(s, "++", " plus plus ")
}

// Words は本文の検索に使う語。RawWords からストップワードを除く。
func Words(s string) []string {
	return slices.DeleteFunc(RawWords(s), func(w string) bool { return stop[w] })
}

// RawWords は英数字の語（小文字）。記号と camelCase の境目で区切る。
// 製品名では "it" なども意味を持つ（git と git-it は別の製品）ので、何も除かない。
func RawWords(s string) []string {
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	var prev rune
	for _, r := range Normalize(s) {
		if !isASCIIAlnum(r) {
			flush()
			prev = r
			continue
		}
		if unicode.IsUpper(r) && (unicode.IsLower(prev) || unicode.IsDigit(prev)) && isASCIIAlnum(prev) {
			flush()
		}
		cur = append(cur, r)
		prev = r
	}
	flush()
	return out
}

func isCJK(r rune) bool {
	return r >= 0x3040 && r <= 0x30ff || r >= 0x3400 && r <= 0x4dbf || r >= 0x4e00 && r <= 0x9fff || r >= 0xff66 && r <= 0xff9f
}

// CJKBigrams は日本語の連続部分を2文字ずつに分ける。
func CJKBigrams(s string) []string {
	var out []string
	var run []rune
	flush := func() {
		if len(run) == 1 {
			out = append(out, string(run))
		}
		for i := 0; i+1 < len(run); i++ {
			out = append(out, string(run[i:i+2]))
		}
		run = run[:0]
	}
	for _, r := range norm.NFKC.String(s) {
		if isCJK(r) {
			run = append(run, r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// Tokenize は全文検索用（英数字の語と日本語bigram）。
func Tokenize(s string) []string { return append(Words(s), CJKBigrams(s)...) }

// Unsplit は camelCase で分かれる単語を、分ける前の形（小文字）で返す。
// "PostgreSQL" は "postgre" "sql" に分かれるが、製品名の側は "postgresql" と書かれる。
func Unsplit(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(Normalize(s), func(r rune) bool { return !isASCIIAlnum(r) }) {
		if len(RawWords(f)) > 1 {
			out = append(out, strings.ToLower(f))
		}
	}
	return out
}

// TokenizeName は製品名の検索用（語、語内の文字3-gram、日本語bigram）。
func TokenizeName(s string) []string {
	ws := append(RawWords(s), Unsplit(s)...)
	out := append([]string(nil), ws...)
	for _, w := range ws {
		g := "^" + w + "$"
		for i := 0; i+3 <= len(g); i++ {
			out = append(out, "#"+g[i:i+3])
		}
	}
	return append(out, CJKBigrams(s)...)
}
