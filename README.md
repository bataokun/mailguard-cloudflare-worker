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
| `SPAM_AI_THRESHOLD` | 任意 | スパム判定の AI 確率の閾値。既定 `0.8`。フィッシングには使われません |
| `PHISHING_AI_THRESHOLD` | 任意 | フィッシング判定の AI 確率の閾値。既定 `0.65`（見逃しコストが大きいためスパムより低め） |
| `MAX_PARSE_BYTES` | 任意 | 本文を解析して判定するサイズ上限（バイト）。既定 `1000000` |
| `MAX_MESSAGE_BYTES` | 任意 | 受信を許可するサイズ上限（バイト）。既定 `5242880`（5MiB）。超過は 5xx で拒否 |
| `OVERSIZE_ACTION` | 任意 | 解析上限超〜許可上限のメールの扱い。`spam`（既定）/ `reject`（5xx拒否）/ `allow`（ヘッダのみで判定して転送） |
| `DANGEROUS_ATTACHMENT_ACTION` | 任意 | 危険な拡張子の添付があるメールの扱い。`spam`（既定）/ `reject`（5xx拒否）/ `allow`（チェック無効化） |
| `AI_MODEL` | 任意 | 判定モデル ID。既定 `@cf/cloudflare/clef`。軽量版は `@cf/cloudflare/clef-flash` |

`wrangler.jsonc` の `keep_vars: true` により、次回以降
`wrangler deploy` してもダッシュボードで設定した変数は消えない。
AI バインディング（`env.AI`）は `wrangler.jsonc` に書いてある。
AI Gateway は経由しないので、プロンプトのログは残らない。

## スパム判定の仕組み

- 本文抽出は `postal-mime` で行い、件名・送信元・Reply-To・本文
  抜粋（最大1,600文字）・リンク先ドメイン・添付ファイル名に、
  認証結果（Cloudflare のフィールドをセグメント単位で読み、コメント
  内の偽装トークンを拾わない）と Cloudflare のスパムスコアを添えて AI に渡す。
  質問は「スパムか」「フィッシングか」の2問で、注文確認・
  領収書・認証コード・心当たりのあるセキュリティ通知は緊急でも
  正規、と判定基準に明示してある。
- スパム扱いになる条件は次のいずれか。
  - AI のスパム確率が `SPAM_AI_THRESHOLD`（既定 0.8）以上
  - AI のフィッシング確率が `PHISHING_AI_THRESHOLD`（既定 0.65）以上
  - Cloudflare のスパムスコアが 4 以上（AI を呼ばずにスパム扱い）
  - DMARC 失敗かつ AI 確率 0.5 以上
  - サイズが解析上限（既定 1MB）超〜許可上限（既定 5MiB）の帯域（理由 `oversize`。既定動作。`OVERSIZE_ACTION=allow` でヘッダのみ判定に戻せる）
  - 危険な拡張子の添付がある（理由 `dangerous-attachment`。実行ファイル・スクリプト類、zip/rar等の圧縮・イメージ系、マクロ付きOffice、html/svg が対象（深くネストして展開できない転送メールも対象）。
HTMLメール内のインライン画像（ロゴ等）は対象外だが、画像と宣言された
だけでは免除されず、拡張子が危険なものは常に含まれる。既定動作はスパム扱い（AI は呼ばない）、`DANGEROUS_ATTACHMENT_ACTION=reject` で 5xx 拒否に切り替え可）
  - MIME の解析に失敗した／パーサ上限に当たった（理由 `parse-failed`。中身を確認できないメールを素通ししないため）
- サイズの扱いは帯域で切り替わる。解析上限以下のメールだけ本文・添付まで読んで判定し、許可上限（既定 5MiB）を超えるメールは SMTP 5xx で拒否する（Cloudflare の受信上限は 25MiB）。`OVERSIZE_ACTION` が `spam` / `reject` の帯域では AI を呼ばない。危険な添付のスパム扱いと Cloudflare スコア4以上のメールも、その時点でスパム確定のため本文整形と AI 呼び出しを省く（`X-Mailguard-AI` は `skipped` になり AI 確率ヘッダは付かない）。解析上限を超えるメールは添付情報を取得できないため、拡張子チェックの対象外になる。圧縮ファイルの中身は開かない（拡張子のみで判定）。
- MIME パーサにも上限（パート数100、ネスト深さ20、ヘッダ256KiB、転送メール内ネスト10、転送アドレス1000）をかけている。上限に当たったメールや解析に失敗したメールは、中身を確認できないためスパム扱いで隔離箱へ転送する（Cloudflare のスコアは引き続き拾ってヘッダに付ける）。落とさず転送する点は変わらない。
- Workers Free プランでは CPU が 10ms/invocation までという制限があるため、上記のサイズ・パーサ上限でコストを抑えている。`wrangler.jsonc` で Workers Logs を有効化済み（判定結果のサマリのみを1行ログとして出力し、予約名・サイズ超過の拒否も同形式で記録する。送信元・件名・本文・添付名はログに出さない）ので、`EXCEEDED_CPU` の発生や CPU 使用量を見て `MAX_PARSE_BYTES` を調整する。フィッシング閾値も同様に、0.5〜0.8帯の実メールを確認しながら調整する。
- 転送時に判定ヘッダを付ける。`X-Mailguard-Verdict`
  （`ham` / `spam` / `unchecked`）、`X-Mailguard-AI-Spam`、
  `X-Mailguard-AI-Phishing`（確率）、`X-Mailguard-Cf-Score`、
  `X-Mailguard-Reasons`、`X-Original-Recipient`。
  通常側に届いたメールの確率分布を見て閾値を調整できる。
- Workers AI の無料枠は1日10,000 Neurons。Clef は入力1,500
  トークン換算で約33 Neurons/通なので、1日100通でも約3,300で
  収まる。無料プランで枠を超えた分は課金されずエラーになり、
  その間は未判定で通常転送に倒れる。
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
- 予約名の一覧は `src/index.js` の `RESERVED` セット。どの語も
  数字や区切り付きの変形（`support-1@`、`info2026@` 等）も含めて
  拒否対象で、判定パターンはこのセットから自動生成される。
  増減はここを編集して再デプロイする。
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
- `support-1@ドメイン` のような予約名の変形 → 同上
- 1MB超〜5MiBのメール → スパム専用アドレスに届き、ヘッダが `spam`（理由 `oversize`。シャドーモード中は通常側に届く）
- 5MiB超のメール → バウンス（5xx）
- 危険な拡張子（`.exe` / `.zip` 等）の添付メール → スパム専用アドレスに届き、理由が `dangerous-attachment`（`DANGEROUS_ATTACHMENT_ACTION=reject` のときはバウンス）
- `test-shop-x7k2@ドメイン` のようなサービス用アドレスへ通常の
  メール → 通常の転送先に届き、ヘッダが `ham`
- 同じアドレスへ露骨な営業・詐欺風メール → スパム専用アドレスに
  届き、ヘッダが `spam`（シャドーモード中は通常側に届く）

Email Routing の Activity log でも結果を確認できる。

## ライセンス

MIT（`LICENSE` 参照）。
