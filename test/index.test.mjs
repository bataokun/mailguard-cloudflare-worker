import assert from "node:assert/strict";
import test from "node:test";

import worker, {
  decideVerdict,
  extractSignals,
  isReservedRecipient,
  parseThreshold,
} from "../src/index.js";

test("reserved local parts are rejected, including variants", () => {
  for (const address of [
    "admin@example.com",
    "ADMIN@example.com",
    "admin+tag@example.com",
    "admin1@example.com",
    "admin-2@example.com",
    "a.d.m.i.n@example.com",
    "root@example.com",
    "root_01@example.com",
    "sys-admin@example.com",
    "administrator@example.com",
    "webmaster@example.com",
    "postmaster@example.com",
    "support@example.com",
    "no-reply@example.com",
    "mailer-daemon@example.com",
  ]) {
    assert.equal(isReservedRecipient(address), true, address);
  }
});

test("per-service addresses are not reserved", () => {
  for (const address of [
    "amazon-x7k2@example.com",
    "mercari@example.com",
    "newsletter-2026@example.com",
    "trial-shop-a1b2c3@example.com",
    "adminshop@example.com",
    "rootbeer@example.com",
  ]) {
    assert.equal(isReservedRecipient(address), false, address);
  }
});

function fakeMessage(to, { rawHeaders = [], subject = "hello", body = "body" } = {}) {
  const raw = [
    ...rawHeaders,
    "From: Shop <noreply@shop.example>",
    `Subject: ${subject}`,
    "Content-Type: text/plain; charset=utf-8",
    "",
    body,
    "",
  ].join("\r\n");
  return {
    to,
    from: "noreply@shop.example",
    raw,
    rawSize: raw.length,
    headers: new Headers({ subject }),
    rejectedWith: null,
    forwards: [],
    setReject(reason) {
      this.rejectedWith = reason;
    },
    async forward(destination, headers) {
      this.forwards.push({ destination, headers });
    },
  };
}

function fakeAi(spam, phishing) {
  return {
    calls: [],
    async run(modelId, request) {
      this.calls.push({ modelId, request });
      return {
        answers: {
          spam: { noul: spam },
          phishing: { noul: phishing },
        },
      };
    },
  };
}

const ENV = {
  DESTINATION_ADDRESS: "me@example.net",
  SPAM_DESTINATION_ADDRESS: "spam-box@example.net",
};

test("worker rejects reserved recipients without calling the AI", async () => {
  const ai = fakeAi(0.99, 0.99);
  const message = fakeMessage("root@example.com");
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.rejectedWith, "Recipient address not accepted");
  assert.deepEqual(message.forwards, []);
  assert.equal(ai.calls.length, 0);
});

test("ham goes to the normal destination with verdict headers", async () => {
  const ai = fakeAi(0.05, 0.01);
  const message = fakeMessage("shop-x7k2@example.com");
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.forwards.length, 1);
  assert.equal(message.forwards[0].destination, "me@example.net");
  assert.equal(message.forwards[0].headers["X-Mailguard-Verdict"], "ham");
  assert.equal(message.forwards[0].headers["X-Mailguard-AI-Spam"], "0.0500");
  // Default model and matching body model field.
  assert.equal(ai.calls[0].modelId, "@cf/cloudflare/clef");
  assert.equal(ai.calls[0].request.model, "clef");
  assert.equal(ai.calls[0].request.state.recipient_alias, "shop-x7k2");
});

test("AI spam verdict diverts to the spam destination", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  await worker.email(message, { ...ENV, AI: fakeAi(0.93, 0.1) });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.equal(message.forwards[0].headers["X-Mailguard-Verdict"], "spam");
  assert.match(message.forwards[0].headers["X-Mailguard-Reasons"], /ai-spam/);
});

test("AI phishing verdict diverts even when spam score is low", async () => {
  const message = fakeMessage("bank-x7k2@example.com");
  await worker.email(message, { ...ENV, AI: fakeAi(0.2, 0.91) });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.match(
    message.forwards[0].headers["X-Mailguard-Reasons"],
    /ai-phishing/,
  );
});

test("threshold variable is honoured", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  await worker.email(message, {
    ...ENV,
    AI: fakeAi(0.6, 0.1),
    SPAM_AI_THRESHOLD: "0.5",
  });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
});

test("without a spam destination, spam is shadow-forwarded normally", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  await worker.email(message, {
    DESTINATION_ADDRESS: "me@example.net",
    AI: fakeAi(0.95, 0.1),
  });
  assert.equal(message.forwards[0].destination, "me@example.net");
  assert.equal(message.forwards[0].headers["X-Mailguard-Verdict"], "spam");
  assert.equal(message.forwards[0].headers["X-Mailguard-Shadow"], "1");
});

test("AI failure falls back to normal delivery, unchecked", async () => {
  const ai = {
    async run() {
      throw new Error("quota exhausted");
    },
  };
  const message = fakeMessage("shop-x7k2@example.com");
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.forwards[0].destination, "me@example.net");
  assert.equal(
    message.forwards[0].headers["X-Mailguard-Verdict"],
    "unchecked",
  );
  assert.equal(message.forwards[0].headers["X-Mailguard-AI"], "error");
});

test("missing AI binding still forwards", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  await worker.email(message, { ...ENV });
  assert.equal(message.forwards[0].destination, "me@example.net");
  assert.equal(
    message.forwards[0].headers["X-Mailguard-AI"],
    "unavailable",
  );
});

test("Cloudflare spam score 4+ diverts even if the AI says ham", async () => {
  const message = fakeMessage("shop-x7k2@example.com", {
    rawHeaders: ["X-Cf-Spamh-Score: 4"],
  });
  await worker.email(message, { ...ENV, AI: fakeAi(0.05, 0.01) });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.match(message.forwards[0].headers["X-Mailguard-Reasons"], /cf-score/);
});

test("spam destination failure falls back to the normal destination", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  const originalForward = message.forward.bind(message);
  message.forward = async (destination, headers) => {
    if (destination === "spam-box@example.net") {
      throw new Error("destination not verified");
    }
    return originalForward(destination, headers);
  };
  await worker.email(message, { ...ENV, AI: fakeAi(0.95, 0.1) });
  assert.equal(message.forwards.length, 1);
  assert.equal(message.forwards[0].destination, "me@example.net");
});

test("missing destination throws instead of rejecting permanently", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  await assert.rejects(() => worker.email(message, {}));
  assert.equal(message.rejectedWith, null);
});

test("extractSignals trusts only Cloudflare's first Authentication-Results", () => {
  const signals = extractSignals([
    {
      key: "authentication-results",
      value: "mx.cloudflare.net; spf=pass; dkim=pass; dmarc=fail",
    },
    {
      key: "authentication-results",
      value: "mx.cloudflare.net; dmarc=pass",
    },
    { key: "x-cf-spamh-score", value: "1" },
    { key: "x-cf-spamh-score", value: "5" },
  ]);
  assert.equal(signals.dmarc, "fail");
  assert.equal(signals.spf, "pass");
  // Maximum wins: a forged low score cannot hide the real one.
  assert.equal(signals.cfScore, 5);
});

test("extractSignals ignores forged Authentication-Results", () => {
  const signals = extractSignals([
    { key: "authentication-results", value: "evil.example; dmarc=pass" },
  ]);
  assert.equal(signals.dmarc, null);
});

test("decideVerdict combines DMARC failure with a borderline AI score", () => {
  const decision = decideVerdict({
    aiSpam: 0.55,
    aiPhishing: 0.1,
    signals: { dmarc: "fail", cfScore: 2 },
    threshold: 0.8,
  });
  assert.equal(decision.spam, true);
  assert.deepEqual(decision.reasons, ["dmarc-fail+ai"]);
});

test("parseThreshold falls back to 0.8 on invalid values", () => {
  assert.equal(parseThreshold(undefined), 0.8);
  assert.equal(parseThreshold("abc"), 0.8);
  assert.equal(parseThreshold("2"), 0.8);
  assert.equal(parseThreshold("0.65"), 0.65);
});
