# 出典と利用条件

HomeVuln のソースコードは MIT License です（[LICENSE](LICENSE)）。以下のデータとソフトウェアには、それぞれの条件が適用されます。

## 脆弱性データ

GitHub Pages で公開するデータは、次の公開データから必要な項目を抽出し、加工したものです。各提供元が HomeVuln の内容を確認・保証するものではありません。

- **NVD (National Vulnerability Database)**（National Institute of Standards and Technology、NIST） — https://nvd.nist.gov/
  This product uses data from the NVD but is not endorsed or certified by the NVD.
  収録内容は NVD のデータを抽出・整形し、説明文を300字までに短縮したもので、NVD が提供するものではありません。
- **CISA Known Exploited Vulnerabilities Catalog** — https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  CC0 1.0。CISA や DHS の推奨を意味しません。
- **JVN iPedia 脆弱性対策情報データベース**（IPA、JPCERT/CC） — https://jvndb.jvn.jp/
  題名、概要、製品名を利用しています（題名と概要は合わせて300字までに短縮しています）。JVN の公式ツールではありません。
  [FAQ](https://jvndb.jvn.jp/nav/jvndb_faq.html) は、引用、転載、再配布に特に制限を設けていないとし、利用時のメールでの連絡を求めています。商用利用は [MyJVN API 利用上の規約](https://jvndb.jvn.jp/apis/termsofuse.html) と同じ扱いで、同規約により内容の保証はなく、予告なく変更・終了されることがあります（2026年12月20日に確認）。
  2026年1月以降、NVD を元にした掲載の概要には、生成 AI による要約が使われています。

## CVE の記録

NVD のデータに含まれる CVE の記録（英語の説明文、開発元の `affected` 欄など）には、[CVE の利用条件](https://www.cve.org/Legal/TermsOfUse)が適用されます。HomeVuln はこれらを抽出・加工しています。

```
Copyright © 1999-2026, The MITRE Corporation. CVE is a trademark of The MITRE Corporation.

CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge,
royalty-free, irrevocable copyright license to reproduce, prepare derivative works of,
publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities
and Exposures (CVE™). Any copy you make for such purposes is authorized provided that
you reproduce MITRE's copyright designation and this license in any such copy.
```

## 依存ライブラリ

exe には次が含まれます。いずれも BSD 3-Clause License（Copyright The Go Authors）です。

- Go 標準ライブラリとランタイム — https://go.dev/LICENSE
- golang.org/x/sys、golang.org/x/term、golang.org/x/text

版を含む部品の一覧（SBOM）は、各 Release の `HomeVuln.exe.cdx.json` です。

```
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
