package match

import (
	"strconv"
	"strings"
)

// Version は比較できる形にした版。
type Version struct {
	parts []part
	Pre   bool // alpha / beta / rc などの正式版でない版
}

type part struct {
	num   int64
	word  string // 数字でない区切り（"p", "a" など）
	isNum bool
}

var preWords = map[string]bool{"rc": true, "beta": true, "alpha": true, "pre": true, "preview": true, "dev": true,
	"snapshot": true, "nightly": true, "canary": true, "milestone": true}

var suffixWords = map[string]bool{"p": true, "u": true, "sp": true, "update": true, "patch": true, "build": true, "r": true}

// ParseVersion は版の文字列を解釈する。解釈できなければ false。
//
// 受け付ける形: 数字で始まり、数字と短い英字が . - _ + で区切られたもの。
// 空白や括弧から後ろは無視する（"6.5.0 (12345)"）。
func ParseVersion(s string) (Version, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexAny(s, " (["); i >= 0 {
		s = s[:i]
	}
	if s == "" || s[0] < '0' || s[0] > '9' {
		return Version{}, false
	}
	var v Version
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			j := i
			for j < len(s) && s[j] >= '0' && s[j] <= '9' {
				j++
			}
			n, err := strconv.ParseInt(s[i:j], 10, 64)
			if err != nil {
				return Version{}, false
			}
			v.parts = append(v.parts, part{num: n, isNum: true})
			i = j
		case c >= 'a' && c <= 'z':
			j := i
			for j < len(s) && s[j] >= 'a' && s[j] <= 'z' {
				j++
			}
			w := s[i:j]
			digitFollows := j < len(s) && s[j] >= '0' && s[j] <= '9'
			switch {
			case preWords[w], (w == "a" || w == "b" || w == "m") && digitFollows: // 3.0a1, 3.0b2, 5.0m1
				v.Pre = true
			case len(w) == 1 || suffixWords[w]: // 1.1.1w, 9.6p1
			default:
				return Version{}, false
			}
			v.parts = append(v.parts, part{word: w})
			i = j
		case c == '.' || c == '-' || c == '_' || c == '+':
			i++
		default:
			return Version{}, false
		}
	}
	return v, true
}

// Compare は a<b なら -1、等しければ 0、a>b なら 1。足りない部分は 0 とみなす。
func Compare(a, b Version) int {
	for i := 0; i < max(len(a.parts), len(b.parts)); i++ {
		x, y := at(a, i), at(b, i)
		switch {
		case x.isNum && y.isNum:
			if x.num != y.num {
				return sign(x.num < y.num)
			}
		case !x.isNum && !y.isNum:
			if x.word != y.word {
				return sign(x.word < y.word)
			}
		case x.isNum: // y は英字。0（欠けている部分）より英字の方が後の版（1.1.1 < 1.1.1a）
			return sign(i >= len(a.parts))
		default:
			return -sign(i >= len(b.parts))
		}
	}
	return 0
}

func at(v Version, i int) part {
	if i < len(v.parts) {
		return v.parts[i]
	}
	return part{isNum: true}
}

func sign(less bool) int {
	if less {
		return -1
	}
	return 1
}

// release は正式版でない印より前の部分。
func release(v Version) Version {
	for i, p := range v.parts {
		if preWords[p.word] || p.word == "a" || p.word == "b" || p.word == "m" {
			return Version{parts: v.parts[:i]}
		}
	}
	return v
}

// SameRelease は、正式版でない印を除いた部分が同じかを返す（3.16.0a3 と 3.16.0）。
func SameRelease(a, b Version) bool { return Compare(release(a), release(b)) == 0 }

// sameScheme は、桁の体系が大きく違う版（例: 16.0.x と 2308）を比べないための確認。
func sameScheme(a, b Version) bool {
	return (at(a, 0).num >= 1000) == (at(b, 0).num >= 1000)
}
