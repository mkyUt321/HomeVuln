//go:build dev

// 開発用ビルド（-tags dev）だけの差し替え。配布するexeには含めない。
//
//	HOMEVULN_DATA_URL  データの取得先（http可）
//	HOMEVULN_PUBKEY    信頼する公開鍵ファイル
//	HOMEVULN_APPS      インストール情報の代わりに読むJSON（テスト用）
package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"

	"homevuln/internal/dataset"
	"homevuln/internal/feed"
	"homevuln/internal/inventory"
	"homevuln/internal/match"
)

var dataURL string

func newFeed() (*feed.Client, error) {
	url := os.Getenv("HOMEVULN_DATA_URL")
	if url == "" {
		url = dataURL
	}
	b, err := os.ReadFile(os.Getenv("HOMEVULN_PUBKEY"))
	if err != nil {
		return nil, errors.New("HOMEVULN_PUBKEY を指定してください")
	}
	key, err := dataset.ParsePublicKey(string(b))
	if err != nil {
		return nil, err
	}
	c := feed.New(url, []ed25519.PublicKey{key}, version)
	c.AllowHTTP = true
	return c, nil
}

func scanApps() ([]match.App, error) {
	path := os.Getenv("HOMEVULN_APPS")
	if path == "" {
		return inventory.Scan()
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var apps []match.App
	return apps, json.Unmarshal(b, &apps)
}
