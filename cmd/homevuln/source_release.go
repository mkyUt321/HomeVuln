//go:build !dev

package main

import (
	"errors"

	"homevuln/internal/feed"
	"homevuln/internal/inventory"
	"homevuln/internal/match"
	"homevuln/keys"
)

// dataURL はデータの公開先。ビルド時に -ldflags "-X main.dataURL=…" で指定する。
var dataURL string

func newFeed() (*feed.Client, error) {
	if dataURL == "" {
		return nil, errors.New("このビルドには脆弱性データの取得先が設定されていません")
	}
	ks, err := keys.Public()
	if err != nil {
		return nil, err
	}
	return feed.New(dataURL, ks, version), nil
}

func scanApps() ([]match.App, error) { return inventory.Scan() }
