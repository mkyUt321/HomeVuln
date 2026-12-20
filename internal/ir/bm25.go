package ir

import (
	"math"
	"sort"
)

const (
	k1 = 1.2
	b  = 0.75
)

type posting struct {
	doc int32
	tf  int32
}

// Index は term → (文書, 出現回数) の転置リストを持ち、BM25で順位付けする。
type Index struct {
	tokenize func(string) []string
	postings map[string][]posting
	docLen   []int32
	total    int64
}

// NewIndex は空の索引を作る。
func NewIndex(tokenize func(string) []string) *Index {
	return &Index{tokenize: tokenize, postings: map[string][]posting{}}
}

// Add は文書を追加し、文書番号（追加順、0から）を返す。
func (x *Index) Add(text string) int {
	id := int32(len(x.docLen))
	toks := x.tokenize(text)
	for _, t := range toks {
		p := x.postings[t]
		if n := len(p); n > 0 && p[n-1].doc == id {
			p[n-1].tf++
			continue
		}
		x.postings[t] = append(p, posting{id, 1})
	}
	x.docLen = append(x.docLen, int32(len(toks)))
	x.total += int64(len(toks))
	return int(id)
}

// Hit は検索結果1件。
type Hit struct {
	Doc   int
	Score float64
}

// Search はBM25の上位k件を返す。
func (x *Index) Search(query string, k int) []Hit {
	n := float64(len(x.docLen))
	if n == 0 || k <= 0 {
		return nil
	}
	avg := float64(x.total) / n
	qtf := map[string]bool{}
	var terms []string
	for _, t := range x.tokenize(query) {
		if !qtf[t] {
			qtf[t] = true
			terms = append(terms, t)
		}
	}
	scores := map[int32]float64{}
	for _, t := range terms {
		p := x.postings[t]
		if len(p) == 0 {
			continue
		}
		df := float64(len(p))
		idf := math.Log(1 + (n-df+0.5)/(df+0.5))
		for _, e := range p {
			tf := float64(e.tf)
			norm := k1 * (1 - b + b*float64(x.docLen[e.doc])/avg)
			scores[e.doc] += idf * tf * (k1 + 1) / (tf + norm)
		}
	}
	hits := make([]Hit, 0, len(scores))
	for d, s := range scores {
		hits = append(hits, Hit{int(d), s})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].Doc < hits[j].Doc
	})
	if len(hits) > k {
		hits = hits[:k]
	}
	return hits
}
