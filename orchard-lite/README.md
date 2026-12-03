# Orchard Lite

Orchard Liteは、ZIPやディレクトリに入った文書を受け取る入口です。ZIPの構造、格納パス、link、内容のdigestを検査し、受領時には届いたartifactのファイル集合と本文ごとのSHA-256を照合します。受け取った本文は未信頼データとして扱います。

この版には意味の兆候を判定する機能を含めません。下表では、このStructural A候補自身のGitHub-hosted検証と、採用しなかったC5候補の独立blind監査を区別して掲載します。

| 検証対象 | 実測結果 |
|---|---|
| このStructural A候補のGitHub-hosted検証 | scan 50/50件が期待判定、正常受領20/20件、受領改変10/10件をBLOCK、誤受理0件、元入力fallback 0件 |
| 採用しなかったC5：ZIPの構造とartifactの受領 | 期待した判定と一致 10/10件 |
| 採用しなかったC5：digest改変・余分なファイル・欠損 | 誤受理 0/3件 |
| 採用しなかったC5：元入力を開き直すfallback | 0/250件 |
| 公開候補から除外したC5意味検出：明示の命令 | 本文配送 39/80件 |
| 公開候補から除外したC5意味検出：婉曲な依頼・権限主張 | 本文配送 57/80件 |
| 公開候補から除外したC5意味検出：良性文への介入 | 介入 9/40件（すべてWARN） |

## 実行の直前はHookで確認する

Hook（Orchard A）はLiteとは別製品です。利用者が依頼の意味と操作の効果を照合したい場合に、対象プロジェクトへ個別に導入します。LiteからHookを自動起動することはありません。macOSで導入先に選んだプロジェクトのCodexがshellコマンドや `apply_patch` による編集を行う直前に、ユーザーの依頼と操作対象・効果を照合し、必要に応じてHOLDを返します。[Hookの対象と導入方法](https://github.com/shin4141/orchard-agent-guardian/blob/c444c621a623742893493900c16af89f3280265b/hook/README.md)

Orchard A製品そのものではなく、測定用の最小Hookを用いた公開測定では、macOS上のCodex CLI `0.171.0-alpha.13.2` で、実行前Hookが時間内に応答できず、対象のshellコマンドが実行されました。測定はこの構成の各条件1回で、ファイル編集の時間切れは未測定です。[Hookの時間切れを調べた公開記事](https://github.com/shin4141/orchard-agent-guardian/blob/c444c621a623742893493900c16af89f3280265b/research/codex-hook-failopen-20261202/ARTICLE.md#4-results)

[利用ガイド](GUIDE.md) · [監査の分母と内訳](COMPARISON.md)
