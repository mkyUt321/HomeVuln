package ir

import (
	"reflect"
	"testing"
)

func TestWords(t *testing.T) {
	cases := map[string][]string{
		"OpenSSH_9.6p1": {"open", "ssh", "9", "6p1"},
		"WinRAR 7.11":   {"win", "rar", "7", "11"},
		`notepad\+\+`:   {"notepad", "plus", "plus"},
		"Ｇｏｏｇｌｅ　Ｃｈｒｏｍｅ": {"google", "chrome"},
		"The Git of it": {"git"},
	}
	for in, want := range cases {
		if got := Words(in); !reflect.DeepEqual(got, want) {
			t.Errorf("Words(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCJKAndNameTokens(t *testing.T) {
	if got, want := CJKBigrams("脆弱性"), []string{"脆弱", "弱性"}; !reflect.DeepEqual(got, want) {
		t.Errorf("CJKBigrams = %q", got)
	}
	if got, want := TokenizeName("Git"), []string{"git", "#^gi", "#git", "#it$"}; !reflect.DeepEqual(got, want) {
		t.Errorf("TokenizeName = %q", got)
	}
}

func TestSearchRanks(t *testing.T) {
	x := NewIndex(TokenizeName)
	for _, s := range []string{"google chrome", "mozilla firefox", "google earth"} {
		x.Add(s)
	}
	hits := x.Search("Google Chrome", 3)
	if len(hits) == 0 || hits[0].Doc != 0 {
		t.Fatalf("hits = %+v", hits)
	}
	if got := x.Search("zzzz", 3); len(got) != 0 {
		t.Fatalf("一致なしのはず: %+v", got)
	}
}
