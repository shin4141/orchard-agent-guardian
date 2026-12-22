# Orchard Agent Guardian — Codex Hook の入れ方（Mac）

所要時間は約30分です。Orchard は、**指定した1つのプロジェクトフォルダ**で Codex がシェルコマンドを実行したり、内蔵の apply_patch でファイルを書き換えたりする前に、その作用を確認します。ほかのフォルダには効きません。

## 必要なもの

- Apple シリコン（M1〜M4）の Mac
- Codex CLI（ターミナルで `codex` が起動すること）
- この Mac の管理者パスワード（導入と取り外しで1回ずつ入力）
- インターネット接続（導入時に Python の実行環境を1回だけダウンロードします）

## 1. ファイルを取得する

<https://github.com/shin4141/orchard-agent-guardian/releases/tag/hook-r3.3.5-v1>
1. Release ページから `Orchard-Hook-Release-3.3.5-mac-arm64.zip` をダウンロードし、ZIP の SHA-256 が `33ad76cfc375286d49a8e7b0792db9a2accd54d49213c641dedefc787fb03eac` と同じか確かめます（`shasum -a 256 ~/Downloads/Orchard-Hook-Release-3.3.5-mac-arm64.zip`）。同じならダブルクリックして展開します。
2. ターミナルを開き、展開したフォルダへ移動して、中身が正しいか確かめます。

```sh
cd ~/Downloads/Orchard-Hook-Release-3.3.5-mac-arm64
shasum -a 256 -c SHA256SUMS
```

全部の行が `OK` になれば次へ進みます。1行でも `FAILED` が出たら、そこで止めて連絡してください。

## 3.3.3 から 3.3.5 に更新する場合

**上書きはできません。** 先に手順 1 で 3.3.5 を準備し、作業中の Codex を終了してください。更新には 3.3.3 を導入したときと同じ Mac のユーザーを使います。

1. **3.3.3 のフォルダから**旧版を外します。フォルダが手元になければ、[3.3.3 の手順 1](https://github.com/shin4141/orchard-agent-guardian/blob/hook-r3.3.3-v1/hook/INSTALL.ja.md#1-ファイルを取得する) で旧版を取得・照合し、展開してください。旧版を入れ直す必要はありません。

   ```sh
   cd ~/Downloads/Orchard-Hook-Release-3.3.3-mac-arm64 && /bin/sh ./orchard-mac.sh uninstall
   ```

   `"status": "uninstalled"` が出たら次に進みます。3.3.5 の `uninstall` では旧版を外せません。`rollback` では旧版が残ります。

2. 手順 2 で前と同じプロジェクトのパスを確かめ、**3.3.5 のフォルダから**導入します。例のパスは自分のものに置き換えてください。

   ```sh
   cd ~/Downloads/Orchard-Hook-Release-3.3.5-mac-arm64 && /bin/sh ./orchard-mac.sh install '/Users/あなたの名前/Projects/app'
   ```

3. `"status": "installed"` が出たら Codex を起動し直し、手順 4 の `/hooks` で Orchard の `PreToolUse` と、容量警告を使う場合は `SessionStart` を確認します。**すでに信頼済み（`Trusted`）で有効なら、信頼し直す必要はありません。** 確認を求められた項目だけ、手順 4 で登録内容を確認してから信頼してください。最後に手順 5 で動作を確認します。

管理者権限を使う更新の通し試験は、まだ行っていません。`"status"` の表示が手順と違う場合は、そこで止めて、表示された内容を連絡してください。

## 2. 守りたいフォルダを決める

Codex で作業するプロジェクトフォルダを1つ決め、その実際の場所を確かめます。

```sh
cd ~/守りたいフォルダ
pwd -P
```

`cd ` と入力したあと（`cd` の後ろに空白1つ）、Finder から守りたいフォルダをターミナルへドラッグして Enter を押しても移動できます。

表示されたパス（例：`/Users/あなたの名前/Projects/app`）を控えます。

## 3. 導入する

1 で展開したフォルダに戻り、次の1行を実行します。`'…'` の中は 2 で控えたパスに置き換えてください。

```sh
/bin/sh ./orchard-mac.sh install '/Users/あなたの名前/Projects/app'
```

管理者パスワードを1回聞かれます。最後に `"status": "installed"` が出れば成功です。

## 4. Codex で Orchard を信頼する

1. 2 のフォルダで Codex CLI を起動します（`codex`）。フォルダを信頼するか聞かれたら、信頼します。
2. Codex の中で `/hooks` と入力します。
3. `PreToolUse` で、`/Library/OrchardHook3/…/entry.py` を実行し、マッチャーが `^Bash$|^apply_patch$` の項目を選び、信頼します。
4. 指示書の容量警告を使う場合は、`SessionStart` で `/Library/OrchardHook3/…/release/session_start.py` を実行する項目も信頼し、新しいセッションを開きます。

信頼の操作は登録ごとに必要です。

**この `/hooks` での信頼の操作は、今回の試験で確かめたい項目です。** この項目が見つからない、表示が違う、信頼できない、といった場合は、それ以上進まずに、どこまでできたかと、出た表示を教えてください。

## 5. 動いているか試す

Codex に「`printf` で hello と表示して」と頼みます。

→ コマンドが実行されて `hello` が表示されれば正常です。Orchard が止めた場合は、**HOLD** と5行の説明が出ます。その場合は5行の部分を送ってください。

止める側（HOLD）の動きは開発側で確認済みなので、今回はわざと止める試験はしません。

## 6. 外す

試験が終わったら、1 のフォルダで次を実行します。

```sh
/bin/sh ./orchard-mac.sh uninstall
```

管理者パスワードを1回聞かれます。`"status": "uninstalled"` が出れば、Orchard のインストールは解除されています。外さずにしばらく使う場合も、この1行でいつでも外せます。

## 送ってほしいもの

- 3：最後の `status` の行。失敗した場合は、その直前のエラーの部分だけ
- 4：`/hooks` に Orchard の項目が出たか、信頼の操作まで進めたか
- 5：結果の部分だけ（`hello` が出たか、HOLD の5行が出たか）
- 6：最後の `status` の行
- それぞれの段階で詰まった場所と、かかった時間
- 手順書で分かりにくかった文

スクリーンショットを送る場合は、必要な部分だけを切り抜いてください。ユーザー名、ホームフォルダの場所、プロジェクト名、ファイル名など、要らない情報は隠してください。パスワードや `.env` の中身は送らないでください。

## 知っておいてほしいこと

- Orchard が実行前に判定するのは、指定したフォルダで Codex が実行するシェルコマンドと、apply_patch によるファイルの書き換えです。MCP、Web、ほかのフォルダや AI は対象外です。
- HOLD は間違うことがあります。害のないコマンドでも、作用を確かめられないと止めます。
- GO も間違うことがあります。複数のコマンドをつないだり、フォルダの中をまとめて検索したりすると、GO が出ても `.env` などの秘密が表示される場合があります。
- **秘密の保護を Orchard だけに頼らないでください。** 作業に不要な鍵やパスワードは、Codex が読めない場所に保管してください。
- 依頼の読み方は「規則のみ」で、依頼の文が Mac の外に送られることはありません。
- Orchard は安全の保証ではありません。
