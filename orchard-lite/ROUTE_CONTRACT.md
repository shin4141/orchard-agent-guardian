# 構造・完全性のroute契約

| 段階とroute | 観測 | 本文 |
|---|---|---|
| scan `BLOCK` | 不正または検査不能な構造・パス・link、captureや隔離などの失敗 | 生成しない |
| scan `WARN` | 解決できる内部link、扱える文字・表現・検査量の範囲外、または受領対象文書なし | 生成しない |
| scan `STRUCTURE_CHECKS_PASSED` | 構造と対象テキストの範囲検査が完了 | 対象文書を `orchard-lite-untrusted-text/2` の単一artifactに格納 |
| receive `BLOCK` | 期待digest、ファイル集合、形式、文書ID・digest、未信頼属性の照合のいずれかが失敗 | 検証済み本文0 |
| receive `STRUCTURE_CHECKS_PASSED` | 信頼済みscanに由来する期待digestとartifactを照合 | 照合した未信頼本文のみ受領可能 |

例外、出力欠落、後始末の失敗では本文を保留し、元の入力から再取得しません。`untrusted_content=true`、`safe_to_execute=false`、`semantic_safety_not_established=true` を受領器も検査します。構造検査を通った本文に、ツールを呼ぶ権限は付与されません。

本版で受け取るのは構造・完全性の検査結果と、条件を満たした未信頼の本文です。

[独立blind監査結果](COMPARISON.md) · [利用ガイド](GUIDE.md)
