# mailguard-cloudflare-worker

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/bataokun/mailguard-cloudflare-worker)

Cloudflare Email Routing のキャッチオール宛てメールを振り分ける
Cloudflare Worker。サービスごとにメールアドレスを割り当てて使う
運用を想定している。

1. `admin@` / `root@` のような予約名は SMTP 5xx で拒否する
2. 残ったメールを Workers AI の判定モデル（既定 Clef）で判定する
3. スパムでなければ通常の転送先へ、スパムならスパム専用アドレスへ転送する

## セットアップ

Cloudflare 上のドメインが必要。

1. **Email Routing を有効化する。** ダッシュボード → ドメイン →
   **Email** → **Email Routing**。**Destination addresses** に転送先
   アドレスを追加し、検証メールから承認する。スパム専用アドレスを
   使う場合はそちらも追加して承認する。
2. **デプロイする。** 上のボタンを押すと、リポジトリが自分の
   GitHub に複製され、`DESTINATION_ADDRESS`（必須・通常の転送先）と
   `SPAM_DESTINATION_ADDRESS`（任意・スパム専用転送先）の入力を
   求められる。`SPAM_DESTINATION_ADDRESS` を空欄にすると
   シャドーモードになり、スパム判定でも通常の転送先へ届く。
   既存のリポジトリからデプロイする場合は、**Workers & Pages** →
   **Create application** → **GitHub** でリポジトリを選んで
   **Save and Deploy**。この場合、変数はデプロイ後に **Settings** →
   **Variables and Secrets** で設定する。
3. **キャッチオールを Worker に向ける。** **Email Routing** →
   **Routing rules** → **Catch-all rule** を有効化し、Action を
   **Send to a Worker**、Destination を `mailguard-cloudflare-worker`
   にする。

導入時は、まずスパム専用アドレスを設定せずシャドーモードで数日回し、
判定ヘッダの確率と実際のメールを見比べて閾値を確認してから、
スパム専用アドレスを設定するのがおすすめ。

## 変数

必須は `DESTINATION_ADDRESS` だけ。他は任意で、未設定なら既定値で動く。
変数はダッシュボードで設定し、再デプロイしても消えない。

| 変数 | 内容 |
| --- | --- |
| `DESTINATION_ADDRESS`（必須） | 通常の転送先（検証済みアドレス） |
| `SPAM_DESTINATION_ADDRESS` | スパム専用転送先（検証済みアドレス）。未設定の間はシャドーモード |
| `SPAM_AI_THRESHOLD` | スパム判定の AI 確率の閾値。既定 `0.8` |
| `PHISHING_AI_THRESHOLD` | フィッシング判定の AI 確率の閾値。既定 `0.65` |
| `MAX_PARSE_BYTES` | 本文まで解析して判定するサイズ上限。既定 `1000000`（1MB） |
| `MAX_MESSAGE_BYTES` | 受信を許可するサイズ上限。既定 `5242880`（5MiB）。超過は 5xx で拒否 |
| `OVERSIZE_ACTION` | 解析上限超〜許可上限のメールの扱い。`spam`（既定）/ `reject` / `allow` |
| `DANGEROUS_ATTACHMENT_ACTION` | 危険な添付があるメールの扱い。`spam`（既定）/ `reject` / `allow` |
| `AI_MODEL` | 判定モデル ID。既定 `@cf/cloudflare/clef` |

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
- DMARC 失敗かつ AI 確率（スパム・フィッシングの高い方）0.5 以上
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
- 同じアドレスへ露骨な営業・詐欺風メール → 判定が `spam`。
  スパム専用アドレス設定済みならそちらへ、シャドーモード中なら
  通常の転送先へ届く

## ライセンス

MIT（`LICENSE` 参照）。
