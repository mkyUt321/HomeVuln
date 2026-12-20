// hvbuild は脆弱性データの構築と署名を行う。
//
//	hvbuild keygen -priv <秘密鍵の保存先> -pub keys/release.pub
//	hvbuild build  -out work/site [-prev https://<owner>.github.io/HomeVuln/] [-force]
//	hvbuild sign   -dir work/site [-keyfile <秘密鍵>] [-pub <公開鍵>]   （既定は環境変数 DATA_SIGNING_KEY）
//	hvbuild verify -dir work/site [-pub <公開鍵>]
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"homevuln/internal/build"
	"homevuln/internal/dataset"
	"homevuln/keys"
)

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 2 {
		log.Fatal("使い方: hvbuild keygen|build|sign|verify")
	}
	cmds := map[string]func([]string) error{"keygen": keygen, "build": runBuild, "sign": sign, "verify": verify}
	cmd, ok := cmds[os.Args[1]]
	if !ok {
		log.Fatalf("不明なコマンド: %s", os.Args[1])
	}
	if err := cmd(os.Args[2:]); err != nil {
		log.Fatal(err)
	}
}

// writeNew は既存のファイルを上書きせずに書く。
func writeNew(path, content string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(content + "\n")
	return err
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	privPath := fs.String("priv", "", "秘密鍵の保存先（リポジトリの外）")
	pubPath := fs.String("pub", "keys/release.pub", "公開鍵の保存先")
	fs.Parse(args)
	if *privPath == "" {
		return errors.New("-priv を指定してください")
	}
	priv, pub, err := dataset.NewKey()
	if err != nil {
		return err
	}
	if err := writeNew(*privPath, priv, 0o600); err != nil {
		return err
	}
	if err := writeNew(*pubPath, pub, 0o644); err != nil {
		os.Remove(*privPath)
		return err
	}
	fmt.Println("秘密鍵:", *privPath, "（公開しないこと。内容は表示しません）")
	fmt.Println("公開鍵:", *pubPath)
	return nil
}

func publicKeys(extra string) ([]ed25519.PublicKey, error) {
	ks, err := keys.Public()
	if err != nil || extra == "" {
		return ks, err
	}
	b, err := os.ReadFile(extra)
	if err != nil {
		return nil, err
	}
	k, err := dataset.ParsePublicKey(string(b))
	if err != nil {
		return nil, err
	}
	return append(ks, k), nil
}

func runBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	out := fs.String("out", "work/site", "出力先")
	work := fs.String("work", "work", "取得した元データの保存先")
	prev := fs.String("prev", "", "公開中サイトのURL")
	rulesDir := fs.String("rules", "rules", "規則のフォルダ")
	pub := fs.String("pub", "", "追加で信頼する公開鍵ファイル")
	force := fs.Bool("force", false, "変化がなくても作り直す")
	firstNVD := fs.Int("first-nvd", 2002, "NVDの最初の年")
	firstJVN := fs.Int("first-jvn", 1998, "JVNの最初の年")
	fs.Parse(args)

	rules, err := build.LoadRules(*rulesDir)
	if err != nil {
		return err
	}
	ks, err := publicKeys(*pub)
	if err != nil {
		return err
	}
	f := build.NewFetcher(log.Printf)
	man, err := build.Publish(context.Background(), f, build.Options{
		Out: *out, Work: *work, PrevURL: *prev, Keys: ks, Rules: rules, Force: *force,
		Sources: build.DefaultSources, Limits: build.DefaultLimits,
		FirstNVD: *firstNVD, FirstJVN: *firstJVN, Now: time.Now().UTC().Truncate(time.Second),
		Verify: verifyMatching(*rulesDir),
	})
	if err != nil {
		return err
	}
	summary, _ := json.Marshal(map[string]any{"core": man.Core, "text": man.Text, "cves": man.Coverage.CVEs,
		"no_cpe": man.Coverage.NoCPE, "products": man.Coverage.Products, "ranges": man.Coverage.Ranges, "sources": man.Sources})
	fmt.Println(string(summary))
	return nil
}

func manifestPath(dir, name string) string {
	return filepath.Join(dir, fmt.Sprintf("v%d", dataset.Schema), name)
}

func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	dir := fs.String("dir", "work/site", "署名するサイト")
	keyFile := fs.String("keyfile", "", "秘密鍵ファイル")
	pub := fs.String("pub", "", "追加で信頼する公開鍵ファイル（開発用の鍵で署名するとき）")
	fs.Parse(args)
	secret := os.Getenv("DATA_SIGNING_KEY")
	if *keyFile != "" {
		b, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		secret = string(b)
	}
	if secret == "" {
		return errors.New("秘密鍵がありません（DATA_SIGNING_KEY または -keyfile）")
	}
	key, err := dataset.ParsePrivateKey(secret)
	if err != nil {
		return err
	}
	man, err := os.ReadFile(manifestPath(*dir, "manifest.json"))
	if err != nil {
		return err
	}
	sig := dataset.Sign(man, key)
	// exeに埋め込まれた公開鍵があれば、対になる鍵で署名したことを確かめる
	if ks, err := keys.Public(); err != nil {
		return err
	} else if len(ks) > 0 {
		if *pub != "" {
			if ks, err = publicKeys(*pub); err != nil {
				return err
			}
		}
		if err := dataset.Verify(man, sig, ks); err != nil {
			return errors.New("秘密鍵が keys/*.pub の公開鍵と対になっていません")
		}
	}
	return os.WriteFile(manifestPath(*dir, "manifest.sig"), sig, 0o644)
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	dir := fs.String("dir", "work/site", "確認するサイト")
	pub := fs.String("pub", "", "追加で信頼する公開鍵ファイル")
	fs.Parse(args)
	ks, err := publicKeys(*pub)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(manifestPath(*dir, "manifest.json"))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(manifestPath(*dir, "manifest.sig"))
	if err != nil {
		return err
	}
	if err := dataset.Verify(raw, sig, ks); err != nil {
		return err
	}
	var m dataset.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	for _, ref := range []dataset.FileRef{m.Core, m.Text} {
		b, err := os.ReadFile(manifestPath(*dir, ref.Name))
		if err != nil {
			return err
		}
		if dataset.SHA256Hex(b) != ref.SHA256 {
			return fmt.Errorf("%s: sha256 が一致しません", ref.Name)
		}
	}
	fmt.Println("OK: 署名とハッシュを確認しました")
	return nil
}
