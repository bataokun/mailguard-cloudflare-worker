# mailguard-cloudflare-worker

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/bataokun/mailguard-cloudflare-worker)

Cloudflare Workers 上で動く、Cloudflare Email Routing 専用の
Worker。対象ドメインのキャッチオールをこの Worker 経由にして、
次の順で処理する。

1. `admin@` / `root@` のような予約名は SMTP 5xx で拒否する
2. 残ったメールを Workers AI の判定モデル（既定 Clef）で判定する
3. スパムでなければ通常の転送先へ、スパムならスパム専用アドレスへ
   転送する

判定には AI の確率に加えて、Cloudflare 自身のスパムスコア
（`X-Cf-Spamh-Score`）と認証結果（SPF / DKIM / DMARC）も使う。
AI がエラー・無料枠切れ・タイムアウトのときは、メールを失わない
よう通常の転送先へ未判定のまま転送する。

## 前提

- 対象ドメインで Email Routing が有効になっていること
- 通常・スパム両方の転送先アドレスが Email Routing の
  Destination addresses で検証済みであること
- デプロイ用の Wrangler（`npm install` で依存 `postal-mime` が入る）

上のボタンでデプロイすると、リポジトリが自分のGitHubアカウントに
複製され、Workers AIバインディング込みでWorkerがデプロイされる。
セットアップ画面で転送先2つ（`DESTINATION_ADDRESS` /
`SPAM_DESTINATION_ADDRESS`）の入力を求められる。ただし
Email Routing側の設定（転送先の検証、キャッチオールをこのWorkerに
向けること）はボタンでは完結しないので、下記の設定を続けて行うこと。

## 設定

### キャッチオール（ダッシュボード設定）

対象ドメインは設定ファイルに書かない。Worker 本体もドメインを
使わず、`@` より前の部分だけを見て判定する。

デプロイと下記の変数設定が終わってから、ダッシュボードで
対象ドメインを選び、Compute > Email Service > Email Routing >
Routing Rules の Catch-all rule を Active にして、Action を
「Send to a Worker」、Destination をこの Worker
（`mailguard-cloudflare-worker`）にする。

### 変数（ダッシュボード設定）

転送先アドレスは設定ファイルに書かず、Worker の変数で渡す。
デプロイ後、ダッシュボードで Workers & Pages > `mailguard-cloudflare-worker` >
Settings > Variables and Secrets > Add から、Type を Variable にして
次を設定する。

| 変数 | 必須 | 内容 |
| --- | --- | --- |
| `DESTINATION_ADDRESS` | 必須 | 通常の転送先（検証済みアドレス） |
| `SPAM_DESTINATION_ADDRESS` | 任意 | スパム専用転送先（検証済みアドレス）。未設定の間はシャドーモードになり、スパム判定でも通常の転送先へ届く（ヘッダで観測できる） |
| `SPAM_AI_THRESHOLD` | 任意 | AI 確率の閾値。既定 `0.8` |
| `AI_MODEL` | 任意 | 判定モデル ID。既定 `@cf/cloudflare/clef`。軽量版は `@cf/cloudflare/clef-flash` |

`wrangler.jsonc` の `keep_vars: true` により、次回以降
`wrangler deploy` してもダッシュボードで設定した変数は消えない。
AI バインディング（`env.AI`）は `wrangler.jsonc` に書いてある。
AI Gateway は経由しないので、プロンプトのログは残らない。

## スパム判定の仕組み

- 本文抽出は `postal-mime` で行い、件名・送信元・Reply-To・本文
  抜粋（最大1,600文字）・リンク先ドメイン・添付ファイル名に、
  認証結果と Cloudflare のスパムスコアを添えて AI に渡す。
  質問は「スパムか」「フィッシングか」の2問で、注文確認・
  領収書・認証コード・心当たりのあるセキュリティ通知は緊急でも
  正規、と判定基準に明示してある。
- スパム扱いになる条件は次のいずれか。
  - AI のスパム確率が閾値以上
  - AI のフィッシング確率が閾値以上
  - Cloudflare のスパムスコアが 4 以上（AI が正規と言っても優先）
  - DMARC 失敗かつ AI 確率 0.5 以上
- 転送時に判定ヘッダを付ける。`X-Mailguard-Verdict`
  （`ham` / `spam` / `unchecked`）、`X-Mailguard-AI-Spam`、
  `X-Mailguard-AI-Phishing`（確率）、`X-Mailguard-Cf-Score`、
  `X-Mailguard-Reasons`、`X-Original-Recipient`。
  通常側に届いたメールの確率分布を見て閾値を調整できる。
- Workers AI の無料枠は1日10,000 Neurons。Clef は入力1,500
  トークン換算で約33 Neurons/通なので、1日100通でも約3,300で
  収まる。無料プランで枠を超えた分は課金されずエラーになり、
  その間は未判定で通常転送に倒れる。
- 2MB を超えるメールは本文を解析せず、ヘッダ情報だけで判定する。
- スパム専用アドレスへの転送が失敗したら（未検証など）、通常の
  転送先へ送り直す。

## デプロイ

```sh
npm install
npm test
npx wrangler deploy
```

デプロイ後、まず上記の変数を設定し、その後でキャッチオールを
この Worker に向けること。`DESTINATION_ADDRESS` が未設定のまま
キャッチオールを向けても、予約名以外のメールは一時エラー
（4xx）で送信側に再試行させるので失われないが、予約名はその
時点で拒否が始まる。

おすすめの導入順は、まず `SPAM_DESTINATION_ADDRESS` を設定せず
シャドーモードで数日回し、ヘッダの確率と実際のメールを見比べて
閾値を確認してから、スパム専用アドレスを設定して振り分けを
有効にすること。

## 注意

- 有効な名前付きルールはキャッチオールより優先される。既存の名前付き
  ルールがある宛先はこの Worker を通らないので、`admin@` 等に転送
  ルールが残っていないか確認すること。
- `admin@` / `postmaster@` / `webmaster@` 系を拒否すると、メールでの
  証明書・ドメイン所有確認は使えない。DNSレコードでの確認に寄せること。
- 予約名の一覧と変種判定は `src/index.js` の `RESERVED` と
  `RESERVED_STEM`。増減はここを編集して再デプロイする。
- Workers AI のモデルは廃止されることがある。判定が急に
  `unchecked` ばかりになったら、モデル廃止を疑い、`AI_MODEL`
  変数で現行モデルに切り替える。
- `wrangler.jsonc` に後から `addresses` を足すとキャッチオール
  ルールが Wrangler 管理になり、その後 `addresses` を消して
  再デプロイするとルール自体が削除される。ダッシュボード設定の
  まま使うなら `addresses` は足さないこと。

## 動作確認

外部のメールから次へ送って確認する。

- `admin@ドメイン` → バウンス（5xx）し、どちらの転送先にも届かない
- `root@ドメイン` → 同上
- `test-shop-x7k2@ドメイン` のようなサービス用アドレスへ通常の
  メール → 通常の転送先に届き、ヘッダが `ham`
- 同じアドレスへ露骨な営業・詐欺風メール → スパム専用アドレスに
  届き、ヘッダが `spam`（シャドーモード中は通常側に届く）

Email Routing の Activity log でも結果を確認できる。

## ライセンス

MIT（`LICENSE` 参照）。
