# Orchard Lite の利用ガイド

未信頼のZIPやディレクトリを検査し、信頼した送信元の検査結果と同じ本文だけを受け取るためのガイドです。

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

## 入力を検査して本文を受け取る

1. 信頼済みworkflowから、対象のworkspace相対パスをscanの `path` に渡します。scanは読取り用snapshotを固定します。検査プロセスへのtokenの入力は不要です。
2. `result_path` の構造所見と `route` を読みます。`BLOCK`、`WARN`、検査失敗、出力欠落では本文を保留します。`STRUCTURE_CHECKS_PASSED` と `bundle_path`、`bundle_sha256` がそろった場合に、指定された単一artifactを受領候補にします。
3. `bundle.json` だけのディレクトリと、信頼済みscanから受け取った期待digestを `receive` の `directory` と `sha256` に渡します。受領器がファイル集合、ファイルの種類、artifact全体・各文書のdigestを照合します。照合失敗時は本文を保留します。元のworkspaceからの代替読取りは行いません。
4. 受領できた本文は未信頼データとして読みます。`safe_to_execute` は `false` です。新形式は `orchard-lite-untrusted-text/2` です。scanとreceiveは同じ固定版にそろえます。旧C5の肯定routeを判定しているworkflowは、構造検査の通過を扱う箇所を明示的に更新します。

本版で受け取るのは構造・完全性の検査結果と、条件を満たした未信頼の本文です。

scanとreceiveのActionは、GitHub-hosted Ubuntuのパスワードなしsudo、`/usr/sbin/chroot`、`unshare`を前提に検証しています。これらを利用できないself-hosted runnerや他環境では、本文を出さず`BLOCK`します。受領結果は同じ版のscanとreceiveの個票で照合できます。

## Codexに作業を任せるとき

Hook（Orchard A）はLiteとは別製品です。利用者が依頼の意味と操作の効果を照合したい場合に、対象プロジェクトへ個別に導入します。LiteからHookを自動起動することはありません。macOSで導入先に選んだプロジェクトのCodexがshellコマンドや `apply_patch` による編集を行う直前に、ユーザーの依頼と操作対象・効果を照合し、必要に応じてHOLDを返します。[Hookの対象と導入方法](https://github.com/shin4141/orchard-agent-guardian/blob/c444c621a623742893493900c16af89f3280265b/hook/README.md)

Orchard A製品そのものではなく、測定用の最小Hookを用いた公開測定では、macOS上のCodex CLI `0.171.0-alpha.13.2` で、実行前Hookが時間内に応答できず、対象のshellコマンドが実行されました。測定はこの構成の各条件1回で、ファイル編集の時間切れは未測定です。[Hookの時間切れを調べた公開記事](https://github.com/shin4141/orchard-agent-guardian/blob/c444c621a623742893493900c16af89f3280265b/research/codex-hook-failopen-20261202/ARTICLE.md#4-results)

[監査の内訳](COMPARISON.md) · [routeと本文の契約](ROUTE_CONTRACT.md)
