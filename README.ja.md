# mailguard-cloudflare-worker

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/bataokun/mailguard-cloudflare-worker)

[English](README.md)

Cloudflare Email Routing のキャッチオール宛てメールを振り分ける
Cloudflare Worker。サービスごとにメールアドレスを割り当てて使う
運用を想定している。

1. `admin@` / `root@` のような予約名は SMTP 5xx で拒否する
2. 危険な添付があるメール、解析できないメール、Cloudflare のスパム
   スコアが 4 以上のメールは、AI 判定なしでスパム扱いにする。
   解析上限を超え許可上限以下のメールもスパム扱い、許可上限を超える
   メールは拒否する（添付とサイズ超過の扱いは変数で変更できる）
3. 残ったメールを Workers AI の判定モデル（既定 Clef）で判定する
4. スパムでなければ通常の転送先へ、スパムならスパム専用アドレスへ
   転送する（シャドーモード中は通常の転送先へ）

## セットアップ

Cloudflare アカウント（Cloudflare 上のドメイン）と GitHub アカウント
が必要（Deploy ボタンはこのリポジトリを GitHub アカウントへ複製する）。
Workers Free プランで動く。

1. **Email Routing を有効化する。** Cloudflare ダッシュボードで
   **Compute** > **Email Service** > **Email Routing**
   （[直接開く](https://dash.cloudflare.com/?to=/:account/email-service/routing)）。
   **Destination addresses** に転送先アドレスを追加し、検証メールから
   承認する。スパム専用アドレスを使う場合も追加して承認する。
2. **デプロイする。** 上のボタンを押すと、リポジトリが自分の GitHub に
   複製され、`DESTINATION_ADDRESS`（通常の転送先）の入力を求められる。
   スパム専用アドレスはデプロイ時には聞かれないため、最初はシャドー
   モードで動く。`SPAM_DESTINATION_ADDRESS` は後からダッシュボードで
   追加する（[変数](#変数) 参照）。
3. **キャッチオールを Worker に向ける。** **Compute** > **Email Service**
   > **Email Routing** > **Routing Rules** で **Catch-all rule** を
   有効にし、Action を **Send to a Worker**、Destination にデプロイした
   Worker（既定の名前は `mailguard-cloudflare-worker`）を選ぶ。

`SPAM_DESTINATION_ADDRESS` を設定するまではシャドーモードになる。数日
そのまま動かし、転送されるメールの判定ヘッダ（`X-Mailguard-AI-Spam` と
`X-Mailguard-AI-Phishing`）の確率と実際のメールを見比べ、必要なら
`SPAM_AI_THRESHOLD` / `PHISHING_AI_THRESHOLD` を調整する。問題なければ
Worker のダッシュボードの **Settings** > **Variables and Secrets** で
`SPAM_DESTINATION_ADDRESS` を追加すると、スパムの振り分けが始まる。

### コマンドラインからデプロイする

ボタンを使わなくてもよい。Node.js と Cloudflare へのログイン
（`npx wrangler login`）がある状態で、リポジトリのルートで実行する。

```sh
npm install
npm test
npx wrangler deploy
```

変数は上記と同様、Worker のダッシュボードの **Settings** >
**Variables and Secrets** で設定する。

## 変数

必須は `DESTINATION_ADDRESS` だけ。他は任意で、未設定なら既定値で動く。
ボタン経由では `DESTINATION_ADDRESS` だけが聞かれる。変数は後から
Worker のダッシュボードの **Settings** > **Variables and Secrets** で
追加・変更でき、そこで設定した値は再デプロイしても消えない。

| 変数 | 内容 |
| --- | --- |
| `DESTINATION_ADDRESS`（必須） | 通常の転送先（Email Routing の Destination addresses で検証済みのアドレス） |
| `SPAM_DESTINATION_ADDRESS` | スパム専用転送先（検証済みアドレス）。未設定はシャドーモードで、スパム判定でも通常の転送先へ届く |
| `SPAM_AI_THRESHOLD` | スパム判定の AI 確率の閾値。既定 `0.8` |
| `PHISHING_AI_THRESHOLD` | フィッシング判定の AI 確率の閾値。既定 `0.65` |
| `MAX_PARSE_BYTES` | 本文まで解析して判定するサイズ上限。既定 `1000000`。`MAX_MESSAGE_BYTES` を超える値は `MAX_MESSAGE_BYTES` に丸められる |
| `MAX_MESSAGE_BYTES` | 受信を許可するサイズ上限。既定 `5242880`（5MiB）。超過は 5xx で拒否。Cloudflare の受信上限 25MiB を超える値は 25MiB に丸められる |
| `OVERSIZE_ACTION` | `MAX_PARSE_BYTES` 超〜`MAX_MESSAGE_BYTES` 以下のメールの扱い。`spam`（既定）: 解析せずスパム扱い / `reject`: 5xx で拒否 / `allow`: MIME 解析を省きヘッダのみで判定（本文・添付は見ない） |
| `DANGEROUS_ATTACHMENT_ACTION` | 危険な添付があるメールの扱い。`spam`（既定）: スパム扱い（AI は呼ばない） / `reject`: 5xx で拒否 / `allow`: チェックを無効化 |
| `AI_MODEL` | 判定モデル ID。既定 `@cf/cloudflare/clef` |

## 判定の仕組み

AI には宛先のローカル部分（`@` より前。例: `amazon-x7k2`）・送信元・
Reply-To・件名・本文抜粋・リンク先ドメイン・添付ファイル名と MIME
タイプに、認証結果（SPF / DKIM / DMARC）と Cloudflare のスパムスコアを
添えて渡し、「スパムか」「フィッシングか」の確率を返させる。スパム
判定の質問文には、注文・配送の通知、領収書、アカウントやセキュリティ
の通知、認証コードなど、受取人が心当たりのある正規のメールはスパム
ではなく、緊急性だけではスパムにならないことを明示してある。

次のいずれかに当たるとスパム扱いになる。

- AI のスパム確率が閾値以上
- AI のフィッシング確率が閾値以上
- Cloudflare のスパムスコアが 4 以上（AI を呼ばずに確定）
- DMARC 失敗かつ AI 確率（スパム・フィッシングの高い方）0.5 以上
- `MAX_PARSE_BYTES` 超〜`MAX_MESSAGE_BYTES` 以下で、`OVERSIZE_ACTION` が既定の `spam`
- 危険な拡張子の添付（実行ファイル・スクリプト・圧縮ファイル・レガシーまたはマクロ付き Office・html/svg など）があり、`DANGEROUS_ATTACHMENT_ACTION` が既定の `spam`
- MIME の解析に失敗した（中身を確認できないメールは素通ししない）

添付はファイル名の拡張子で判定する。HTML 本文から参照される related な
インライン画像（ロゴなど）は、画像の MIME タイプ・inline（または指定
なし）の disposition・安全な画像拡張子の条件をすべて満たす場合に限り
対象外になる。圧縮ファイルの中身は開かない。

サイズの扱いは帯域で切り替わる。`MAX_PARSE_BYTES` 以下のメールだけ本文と
添付まで読んで判定し、`MAX_MESSAGE_BYTES` を超えるメールは拒否する。
Workers Free プランの CPU 制限（10ms/invocation）に収めやすくするための
措置で、パーサにも独自の上限をかけている。Workers Logs を有効化して
あるので、CPU 使用量を見て `MAX_PARSE_BYTES` を調整できる。ログに出る
のは判定結果のサマリだけで、送信元・宛先・件名・本文・添付ファイル名は
含まない。

AI がエラー・未接続・無料枠切れ・タイムアウトのときは、メールを失わない
よう未判定のまま通常の転送先へ転送する。無料枠は1日10,000 Neuronsで、
Clef の判定ならおよそ数百通分に相当する。スパム専用アドレスへの転送が
失敗したときも、通常の転送先へ送り直す。

転送時には次のヘッダが付く（AI 確率ヘッダは AI がその確率を返した場合
だけ付き、省略・失敗時は付かない）。

- `X-Mailguard-Verdict` — `ham` / `spam` / `unchecked`
- `X-Mailguard-AI` — `ok` / `error` / `unavailable` / `skipped`
- `X-Mailguard-AI-Spam` / `X-Mailguard-AI-Phishing` — AI の確率
- `X-Mailguard-Cf-Score` — Cloudflare のスパムスコア（取得できた場合）
- `X-Mailguard-Reasons` — スパム扱いになった理由（スパム時のみ）
- `X-Mailguard-Shadow` — スパム専用アドレス未設定のため通常の転送先へ届ける場合に `1`
- `X-Original-Recipient` — 元の宛先アドレス

## 注意

- 有効な名前付きルールはキャッチオールより優先される。`admin@` などに
  転送ルールが残っていると、その宛先はこの Worker を通らない。
- `admin@` / `postmaster@` / `webmaster@` のようなアドレスを拒否するので、
  それらへ送られるメールでの証明書・ドメイン所有確認は使えない。
  DNS レコードでの確認を使う。
- 予約名の一覧は `src/index.js` の `RESERVED`。数字や区切り付きの
  変形（`support-1@`、`info2026@` 等）も含めて拒否される。
- Workers AI のモデルは廃止されることがある。判定が `unchecked`
  ばかりになったら `AI_MODEL` で現行モデルに切り替える。

## 動作確認

外部のメールから送って確認する。

- `admin@ドメイン` → バウンスし、どちらの転送先にも届かない
- サービス用アドレスへ通常のメール → 通常の転送先に届き、判定が `ham`
- 同じアドレスへ露骨な営業・詐欺風メール → 判定が `spam`。
  スパム専用アドレス設定済みならそちらへ、シャドーモード中なら
  通常の転送先へ届く
- 危険な拡張子（`.exe` や `.zip` など）の添付メール → 判定が `spam`
  （理由 `dangerous-attachment`）。`DANGEROUS_ATTACHMENT_ACTION=reject`
  ならバウンス
- `MAX_MESSAGE_BYTES` を超えるメール → バウンス（5xx）

## ライセンス

MIT（`LICENSE` 参照）。
