# mailguard-cloudflare-worker

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/bataokun/mailguard-cloudflare-worker)

Cloudflare Email Routing のキャッチオール宛てメールを振り分ける
Cloudflare Worker。サービスごとにメールアドレスを割り当てて使う
運用を想定している。

処理は次の順で行う。

1. `admin@` / `root@` のような予約名は SMTP 5xx で拒否する
2. 残ったメールを Workers AI の判定モデル（既定 Clef）で判定する
3. スパムでなければ通常の転送先へ、スパムならスパム専用アドレスへ転送する

## 導入

前提は、対象ドメインで Email Routing が有効になっていることと、
転送先アドレスが Destination addresses で検証済みであること。

上のボタンでデプロイすると、リポジトリが自分の GitHub アカウントに
複製され、Worker がデプロイされる。セットアップ画面で転送先2つの
入力を求められる。

デプロイ後は、ダッシュボードで対象ドメインの Email Routing >
Routing Rules > Catch-all rule を Active にし、Action を
「Send to a Worker」、Destination をこの Worker にする。

手元からデプロイする場合は次の通り。

```sh
npm install
npm test
npx wrangler deploy
```

その後、Workers & Pages > `mailguard-cloudflare-worker` >
Settings > Variables and Secrets で下記の変数を設定してから、
キャッチオールをこの Worker に向ける。

## 変数

| 変数 | 必須 | 内容 |
| --- | --- | --- |
| `DESTINATION_ADDRESS` | 必須 | 通常の転送先（検証済みアドレス） |
| `SPAM_DESTINATION_ADDRESS` | 任意 | スパム専用転送先（検証済みアドレス）。未設定の間はシャドーモードになり、スパム判定でも通常の転送先へ届く |
| `SPAM_AI_THRESHOLD` | 任意 | スパム判定の AI 確率の閾値。既定 `0.8` |
| `PHISHING_AI_THRESHOLD` | 任意 | フィッシング判定の AI 確率の閾値。既定 `0.65` |
| `MAX_PARSE_BYTES` | 任意 | 本文まで解析して判定するサイズ上限。既定 `1000000`（1MB） |
| `MAX_MESSAGE_BYTES` | 任意 | 受信を許可するサイズ上限。既定 `5242880`（5MiB）。超過は 5xx で拒否 |
| `OVERSIZE_ACTION` | 任意 | 解析上限超〜許可上限のメールの扱い。`spam`（既定）/ `reject` / `allow` |
| `DANGEROUS_ATTACHMENT_ACTION` | 任意 | 危険な添付があるメールの扱い。`spam`（既定）/ `reject` / `allow` |
| `AI_MODEL` | 任意 | 判定モデル ID。既定 `@cf/cloudflare/clef` |

対象ドメインも転送先アドレスも、設定ファイルには書かない。
変数はダッシュボードで設定し、`keep_vars: true` により再デプロイ
しても消えない。

導入時は、まず `SPAM_DESTINATION_ADDRESS` を設定せずシャドーモードで
数日回し、判定ヘッダの確率と実際のメールを見比べて閾値を確認して
から、スパム専用アドレスを設定するのがおすすめ。

## 判定の仕組み

AI には件名・送信元・本文抜粋・リンク先ドメイン・添付ファイル名に、
認証結果（SPF / DKIM / DMARC）と Cloudflare のスパムスコアを添えて
渡し、「スパムか」「フィッシングか」の確率を返す。注文確認・
認証コード・心当たりのあるセキュリティ通知は、緊急な文面でも
正規として扱うよう判定基準に明示してある。

次のいずれかに当たるとスパム扱いになる。

- AI のスパム確率が閾値以上
- AI のフィッシング確率が閾値以上
- Cloudflare のスパムスコアが 4 以上
- DMARC 失敗かつ AI 確率 0.5 以上
- サイズが解析上限超〜許可上限の帯域（`OVERSIZE_ACTION` で変更可）
- 危険な拡張子の添付がある（実行ファイル・スクリプト・圧縮ファイル・
  マクロ付き Office・html/svg など。`DANGEROUS_ATTACHMENT_ACTION` で変更可）
- MIME の解析に失敗した（中身を確認できないメールは素通ししない）

サイズの扱いは帯域で切り替わる。解析上限以下のメールだけ本文と
添付まで読んで判定し、許可上限を超えるメールは拒否する。これは
Workers Free プランの CPU 制限（10ms/invocation）に収めるためで、
パーサにも上限をかけている。Workers Logs を有効化してあるので、
CPU 使用量を見て `MAX_PARSE_BYTES` を調整できる。ログに出るのは
判定結果のサマリだけで、送信元・件名・本文は含まない。

AI がエラー・無料枠切れ・タイムアウトのときは、メールを失わない
よう未判定のまま通常の転送先へ転送する。無料枠は1日10,000 Neurons
で、Clef なら1日100通程度でも十分に収まる。スパム専用アドレスへの
転送が失敗したときも、通常の転送先へ送り直す。

転送時には判定ヘッダが付く。

- `X-Mailguard-Verdict` — `ham` / `spam` / `unchecked`
- `X-Mailguard-AI-Spam` / `X-Mailguard-AI-Phishing` — AI の確率
- `X-Mailguard-Cf-Score` — Cloudflare のスパムスコア
- `X-Mailguard-Reasons` — スパム扱いになった理由
- `X-Original-Recipient` — 元の宛先アドレス

## 注意

- 有効な名前付きルールはキャッチオールより優先される。`admin@` 等に
  転送ルールが残っていると、その宛先はこの Worker を通らない。
- `admin@` / `postmaster@` / `webmaster@` 系を拒否するので、メールでの
  証明書・ドメイン所有確認は使えない。DNS レコードでの確認を使う。
- 予約名の一覧は `src/index.js` の `RESERVED`。数字や区切り付きの
  変形（`support-1@`、`info2026@` 等）も含めて拒否される。
- Workers AI のモデルは廃止されることがある。判定が `unchecked`
  ばかりになったら `AI_MODEL` で現行モデルに切り替える。

## 動作確認

外部のメールから送って確認する。

- `admin@ドメイン` → バウンスし、どちらの転送先にも届かない
- サービス用アドレスへ通常のメール → 通常の転送先に届き、判定が `ham`
- 同じアドレスへ露骨な営業・詐欺風メール → スパム専用アドレスに届き、判定が `spam`

## ライセンス

MIT（`LICENSE` 参照）。
