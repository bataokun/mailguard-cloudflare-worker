import assert from "node:assert/strict";
import test from "node:test";

import worker, {
  RESERVED,
  buildState,
  decideVerdict,
  extractSignals,
  hasDangerousAttachment,
  isReservedRecipient,
  parseSizeLimits,
  parseThreshold,
} from "../src/index.js";

// The worker emits one structured log line per classified mail; keep
// test output clean and let the log test inspect the captured lines.
const logLines = [];
const errorLines = [];
console.log = (...args) => {
  logLines.push(args.map(String).join(" "));
};
console.error = (...args) => {
  errorLines.push(args.map(String).join(" "));
};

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
    '"admin"@example.com',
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
    "amazon2026@example.com",
    "salesforce2026@example.com",
    "shopinfo@example.com",
    '"admin@x"@example.com',
  ]) {
    assert.equal(isReservedRecipient(address), false, address);
  }
});

test("every reserved word stays reserved with a numeric suffix", () => {
  for (const word of RESERVED) {
    for (const local of [word, `${word}1`, `${word}-2`, `${word}_2026`]) {
      assert.equal(isReservedRecipient(`${local}@example.com`), true, local);
    }
  }
});

function fakeMessage(
  to,
  {
    rawHeaders = [],
    subject = "hello",
    body = "body",
    html = null,
    attachments = [],
    partCount = 1,
    rawSize = null,
  } = {},
) {
  let contentType = "text/plain; charset=utf-8";
  let payload = body;
  if (attachments.length > 0 || partCount > 1) {
    contentType = "multipart/mixed; boundary=B";
    const parts = [
      `--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n${body}`,
      ...attachments.map(
        (filename) =>
          `--B\r\nContent-Type: application/octet-stream; name="${filename}"\r\n` +
          `Content-Disposition: attachment; filename="${filename}"\r\n` +
          "Content-Transfer-Encoding: base64\r\n\r\naGk=",
      ),
    ];
    for (let i = parts.length; i < partCount; i++) {
      parts.push(`--B\r\nContent-Type: text/plain\r\n\r\npart ${i}`);
    }
    payload = `${parts.join("\r\n")}\r\n--B--`;
  } else if (html !== null) {
    contentType = "text/html; charset=utf-8";
    payload = html;
  }
  const raw = [
    ...rawHeaders,
    "From: Shop <noreply@shop.example>",
    `Subject: ${subject}`,
    "MIME-Version: 1.0",
    `Content-Type: ${contentType}`,
    "",
    payload,
    "",
  ].join("\r\n");
  const headerInit = { subject };
  for (const line of rawHeaders) {
    const colon = line.indexOf(":");
    if (colon > 0) {
      headerInit[line.slice(0, colon).trim()] = line.slice(colon + 1).trim();
    }
  }
  return {
    to,
    from: "noreply@shop.example",
    raw,
    rawSize: rawSize ?? raw.length,
    headers: new Headers(headerInit),
    rejectedWith: null,
    forwards: [],
    setReject(reason) {
      this.rejectedWith = reason;
    },
    async forward(destination, headers) {
      // Match the Worker runtime: forward() requires a Headers object.
      if (!(headers instanceof Headers)) {
        throw new TypeError(
          "Failed to execute 'forward' on 'ForwardableEmailMessage': parameter 2 is not of type 'Headers'.",
        );
      }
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
  assert.equal(message.forwards[0].headers.get("X-Mailguard-Verdict"), "ham");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-AI-Spam"), "0.0500");
  // Default model and matching body model field.
  assert.equal(ai.calls[0].modelId, "@cf/cloudflare/clef");
  assert.equal(ai.calls[0].request.model, "clef");
  assert.equal(ai.calls[0].request.state.recipient_alias, "shop-x7k2");
});

test("AI spam verdict diverts to the spam destination", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  await worker.email(message, { ...ENV, AI: fakeAi(0.93, 0.1) });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-Verdict"), "spam");
  assert.match(message.forwards[0].headers.get("X-Mailguard-Reasons"), /ai-spam/);
});

test("AI phishing verdict diverts even when spam score is low", async () => {
  const message = fakeMessage("bank-x7k2@example.com");
  await worker.email(message, { ...ENV, AI: fakeAi(0.2, 0.91) });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.match(
    message.forwards[0].headers.get("X-Mailguard-Reasons"),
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
  assert.equal(message.forwards[0].headers.get("X-Mailguard-Verdict"), "spam");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-Shadow"), "1");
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
    message.forwards[0].headers.get("X-Mailguard-Verdict"),
    "unchecked",
  );
  assert.equal(message.forwards[0].headers.get("X-Mailguard-AI"), "error");
});

test("missing AI binding still forwards", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  await worker.email(message, { ...ENV });
  assert.equal(message.forwards[0].destination, "me@example.net");
  assert.equal(
    message.forwards[0].headers.get("X-Mailguard-AI"),
    "unavailable",
  );
});

test("Cloudflare spam score 4+ diverts without calling the AI", async () => {
  const ai = fakeAi(0.05, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    rawHeaders: ["X-Cf-Spamh-Score: 4"],
  });
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.match(message.forwards[0].headers.get("X-Mailguard-Reasons"), /cf-score/);
  assert.equal(message.forwards[0].headers.get("X-Mailguard-AI"), "skipped");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-AI-Spam"), null);
  assert.equal(ai.calls.length, 0);
});

test("spam destination failure falls back to the normal destination", async () => {
  errorLines.length = 0;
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
  assert.equal(errorLines.length, 1);
  const logged = JSON.parse(errorLines[0]);
  assert.equal(logged.event, "forward-failed");
  assert.equal(logged.stage, "primary");
  assert.equal(logged.route, "spam");
  assert.equal(logged.message, "destination not verified");
  assert.equal(errorLines[0].includes("spam-box@example.net"), false);
  assert.equal(errorLines[0].includes("me@example.net"), false);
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
    spamThreshold: 0.8,
    phishingThreshold: 0.65,
  });
  assert.equal(decision.spam, true);
  assert.deepEqual(decision.reasons, ["dmarc-fail+ai"]);
});

test("parseThreshold falls back to 0.8 on invalid values", () => {
  assert.equal(parseThreshold(undefined), 0.8);
  assert.equal(parseThreshold("abc"), 0.8);
  assert.equal(parseThreshold("2"), 0.8);
  assert.equal(parseThreshold("0.65"), 0.65);
  // Explicit fallback (used for the phishing threshold).
  assert.equal(parseThreshold(undefined, 0.65), 0.65);
  assert.equal(parseThreshold("abc", 0.65), 0.65);
  assert.equal(parseThreshold("0.5", 0.65), 0.5);
});

test("decideVerdict uses separate spam and phishing thresholds", () => {
  const signals = { dmarc: null, cfScore: null };
  // Defaults: spam 0.8, phishing 0.65.
  assert.deepEqual(
    decideVerdict({ aiSpam: 0.7, aiPhishing: 0.7, signals }).reasons,
    ["ai-phishing"],
  );
  assert.deepEqual(
    decideVerdict({ aiSpam: 0.85, aiPhishing: 0.6, signals }).reasons,
    ["ai-spam"],
  );
  // Exact boundaries trigger (>=).
  assert.deepEqual(
    decideVerdict({ aiSpam: 0.8, aiPhishing: 0, signals }).reasons,
    ["ai-spam"],
  );
  assert.deepEqual(
    decideVerdict({ aiSpam: 0, aiPhishing: 0.65, signals }).reasons,
    ["ai-phishing"],
  );
  // Dangerous attachment is a deterministic reason on its own.
  const dangerous = decideVerdict({
    aiSpam: 0,
    aiPhishing: 0,
    signals,
    dangerousAttachment: true,
  });
  assert.equal(dangerous.spam, true);
  assert.deepEqual(dangerous.reasons, ["dangerous-attachment"]);
});

test("phishing threshold defaults to 0.65 while spam stays at 0.8", async () => {
  const phishy = fakeMessage("bank-x7k2@example.com");
  await worker.email(phishy, { ...ENV, AI: fakeAi(0.1, 0.7) });
  assert.equal(phishy.forwards[0].destination, "spam-box@example.net");
  assert.match(phishy.forwards[0].headers.get("X-Mailguard-Reasons"), /ai-phishing/);

  const spammy = fakeMessage("shop-x7k2@example.com");
  await worker.email(spammy, { ...ENV, AI: fakeAi(0.7, 0.1) });
  assert.equal(spammy.forwards[0].destination, "me@example.net");
  assert.equal(spammy.forwards[0].headers.get("X-Mailguard-Verdict"), "ham");
});

test("PHISHING_AI_THRESHOLD overrides the phishing default", async () => {
  const raised = fakeMessage("bank-x7k2@example.com");
  await worker.email(raised, {
    ...ENV,
    AI: fakeAi(0.1, 0.7),
    PHISHING_AI_THRESHOLD: "0.9",
  });
  assert.equal(raised.forwards[0].destination, "me@example.net");

  const invalid = fakeMessage("bank-x7k2@example.com");
  await worker.email(invalid, {
    ...ENV,
    AI: fakeAi(0.1, 0.7),
    PHISHING_AI_THRESHOLD: "abc",
  });
  // Invalid values fall back to 0.65, not to the spam default 0.8.
  assert.equal(invalid.forwards[0].destination, "spam-box@example.net");
});

test("out-of-range numeric character references do not throw", async () => {
  const ai = fakeAi(0.01, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    html: "<p>&#65; &#999999999; &#55296; hello</p>",
  });
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.rejectedWith, null);
  assert.equal(message.forwards[0].destination, "me@example.net");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-Verdict"), "ham");
  // The parsed body reached the AI (the headers-only retry path cannot
  // produce this excerpt): &#65; decoded to "A", invalid ones to space.
  assert.equal(ai.calls[0].request.state.body_excerpt, "A hello");
});

test("crafted HTML with bare '<' characters is stripped in linear time", async () => {
  const ai = fakeAi(0.01, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    html: `<p>hello</p>${"<".repeat(100_000)}<script>${"x".repeat(50_000)}`,
  });
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.forwards[0].destination, "me@example.net");
  assert.match(ai.calls[0].request.state.body_excerpt, /hello/);
});

test("mail exceeding the parser part limit fails closed to spam", async () => {
  const ai = fakeAi(0.01, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    rawHeaders: ["X-Cf-Spamh-Score: 4"],
    partCount: 150,
  });
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.match(message.forwards[0].headers.get("X-Mailguard-Reasons"), /parse-failed/);
  assert.match(message.forwards[0].headers.get("X-Mailguard-Reasons"), /cf-score/);
  assert.equal(ai.calls.length, 0);
});

test("parser-limit mail with a dangerous attachment never reaches the inbox", async () => {
  const ai = fakeAi(0.01, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    rawHeaders: ["X-Cf-Spamh-Score: 1"],
    attachments: ["evil.exe"],
    partCount: 150,
  });
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.match(message.forwards[0].headers.get("X-Mailguard-Reasons"), /parse-failed/);
  assert.equal(ai.calls.length, 0);
});

test("parseSizeLimits defaults, fallbacks, and normalization", () => {
  assert.deepEqual(parseSizeLimits({}), {
    parseBytes: 1_000_000,
    messageBytes: 5 * 1024 * 1024,
  });
  assert.deepEqual(
    parseSizeLimits({ MAX_PARSE_BYTES: "2000000", MAX_MESSAGE_BYTES: "10000000" }),
    { parseBytes: 2_000_000, messageBytes: 10_000_000 },
  );
  assert.deepEqual(
    parseSizeLimits({ MAX_PARSE_BYTES: "abc", MAX_MESSAGE_BYTES: "-1" }),
    { parseBytes: 1_000_000, messageBytes: 5 * 1024 * 1024 },
  );
  // Parse limit above the message limit is clamped down to it.
  assert.deepEqual(
    parseSizeLimits({ MAX_PARSE_BYTES: "9000000", MAX_MESSAGE_BYTES: "4000000" }),
    { parseBytes: 4_000_000, messageBytes: 4_000_000 },
  );
  // Message limit is clamped to Cloudflare's 25 MiB inbound ceiling.
  assert.equal(
    parseSizeLimits({ MAX_MESSAGE_BYTES: "999999999" }).messageBytes,
    25 * 1024 * 1024,
  );
  // Fractional values that floor to 0 fall back instead of zeroing out.
  assert.equal(
    parseSizeLimits({ MAX_MESSAGE_BYTES: "0.5" }).messageBytes,
    5 * 1024 * 1024,
  );
  assert.equal(parseSizeLimits({ MAX_PARSE_BYTES: "1.9" }).parseBytes, 1);
});

test("oversize mail is spam by default without calling the AI", async () => {
  const ai = fakeAi(0.01, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    rawHeaders: ["X-Cf-Spamh-Score: 1"],
    rawSize: 1_000_001,
  });
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-Verdict"), "spam");
  assert.match(message.forwards[0].headers.get("X-Mailguard-Reasons"), /oversize/);
  assert.equal(message.forwards[0].headers.get("X-Mailguard-Cf-Score"), "1");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-AI"), "skipped");
  assert.equal(ai.calls.length, 0);
});

test("mail exactly at the parse limit is still judged normally", async () => {
  const message = fakeMessage("shop-x7k2@example.com", {
    rawSize: 1_000_000,
  });
  await worker.email(message, { ...ENV, AI: fakeAi(0.05, 0.01) });
  assert.equal(message.forwards[0].destination, "me@example.net");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-Verdict"), "ham");
});

test("OVERSIZE_ACTION=allow falls back to headers-only judging", async () => {
  const ai = fakeAi(0.05, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", { rawSize: 2_000_000 });
  await worker.email(message, { ...ENV, AI: ai, OVERSIZE_ACTION: "allow" });
  assert.equal(message.forwards[0].destination, "me@example.net");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-Verdict"), "ham");
  assert.equal(ai.calls.length, 1);
});

test("OVERSIZE_ACTION=reject rejects the oversize band", async () => {
  const ai = fakeAi(0.01, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", { rawSize: 2_000_000 });
  await worker.email(message, { ...ENV, AI: ai, OVERSIZE_ACTION: "reject" });
  assert.equal(message.rejectedWith, "Message too large");
  assert.deepEqual(message.forwards, []);
  assert.equal(ai.calls.length, 0);
});

test("mail above MAX_MESSAGE_BYTES is always rejected", async () => {
  const ai = fakeAi(0.01, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    rawSize: 5 * 1024 * 1024 + 1,
  });
  await worker.email(message, { ...ENV, AI: ai, OVERSIZE_ACTION: "allow" });
  assert.equal(message.rejectedWith, "Message too large");
  assert.deepEqual(message.forwards, []);
  assert.equal(ai.calls.length, 0);
});

test("hasDangerousAttachment matches the final extension case-insensitively", () => {
  assert.equal(hasDangerousAttachment([{ filename: "photo.JPG" }]), false);
  assert.equal(hasDangerousAttachment([{ filename: "notes.txt" }]), false);
  assert.equal(hasDangerousAttachment([{ filename: "no-extension" }]), false);
  assert.equal(hasDangerousAttachment([{ filename: "evil.pdf.exe" }]), true);
  assert.equal(hasDangerousAttachment([{ filename: "archive.ZIP" }]), true);
  assert.equal(hasDangerousAttachment(["setup.msi"]), true);
  assert.equal(hasDangerousAttachment([]), false);
  assert.equal(hasDangerousAttachment(undefined), false);
  // Evasion spellings: trailing dot/space/separator, ADS suffix, NUL.
  assert.equal(hasDangerousAttachment([{ filename: "evil.exe." }]), true);
  assert.equal(hasDangerousAttachment([{ filename: "evil.exe " }]), true);
  assert.equal(hasDangerousAttachment([{ filename: "evil.exe/" }]), true);
  assert.equal(hasDangerousAttachment([{ filename: "dir\\evil.exe" }]), true);
  assert.equal(hasDangerousAttachment([{ filename: "evil.exe::$DATA" }]), true);
  assert.equal(hasDangerousAttachment([{ filename: "evil.exe\0.jpg" }]), true);
  assert.equal(hasDangerousAttachment([{ filename: "evil.exe.pdf" }]), false);
  assert.equal(hasDangerousAttachment([{ filename: ".exe" }]), true);
  assert.equal(hasDangerousAttachment([{ filename: "backup.tgz" }]), true);
  assert.equal(hasDangerousAttachment([{ filename: "run.sh" }]), true);
  assert.equal(hasDangerousAttachment([{ filename: "shortcut.url" }]), true);
  // Related inline images (HTML logos) are not opening-able attachments.
  assert.equal(
    hasDangerousAttachment([
      { filename: "logo.svg", mimeType: "image/svg+xml", related: true },
    ]),
    false,
  );
  assert.equal(
    hasDangerousAttachment([
      { filename: "logo.svg", mimeType: "image/svg+xml", related: false },
    ]),
    true,
  );
  // Declared image MIME + related flag must never exempt a dangerous
  // extension, whatever the disposition claims.
  assert.equal(
    hasDangerousAttachment([
      { filename: "evil.exe", mimeType: "image/png", related: true, disposition: "attachment" },
    ]),
    true,
  );
  assert.equal(
    hasDangerousAttachment([
      { filename: "evil.exe", mimeType: "image/png", related: true, disposition: "inline" },
    ]),
    true,
  );
  assert.equal(
    hasDangerousAttachment([
      { filename: "evil.exe\0.png", mimeType: "image/png", related: true, disposition: "inline" },
    ]),
    true,
  );
  assert.equal(
    hasDangerousAttachment([
      { filename: "logo.png", mimeType: "image/png", related: true, disposition: "inline" },
    ]),
    false,
  );
  // Trailing junk before an ADS colon is stripped after the split too.
  assert.equal(hasDangerousAttachment([{ filename: "evil.exe.::$DATA" }]), true);
  assert.equal(hasDangerousAttachment([{ filename: "evil.exe\t::$DATA" }]), true);
  // Parser-truncated nested forwarding mail is opaque: dangerous.
  assert.equal(
    hasDangerousAttachment([
      { filename: null, mimeType: "message/rfc822", rfc822DepthExceeded: true },
    ]),
    true,
  );
});

test("dangerous attachments are spam by default without calling the AI", async () => {
  const ai = fakeAi(0.05, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    attachments: ["invoice.pdf", "setup.MSI"],
    rawHeaders: ["X-Cf-Spamh-Score: 4"],
  });
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  const reasons = message.forwards[0].headers.get("X-Mailguard-Reasons");
  assert.match(reasons, /dangerous-attachment/);
  assert.match(reasons, /cf-score/);
  assert.equal(message.forwards[0].headers.get("X-Mailguard-AI"), "skipped");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-AI-Phishing"), null);
  assert.equal(ai.calls.length, 0);
});

test("archive attachments are treated as dangerous", async () => {
  const ai = fakeAi(0.05, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    attachments: ["backup.zip"],
  });
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.equal(
    message.forwards[0].headers.get("X-Mailguard-Reasons"),
    "dangerous-attachment",
  );
  assert.equal(message.forwards[0].headers.get("X-Mailguard-AI"), "skipped");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-AI-Spam"), null);
  assert.equal(ai.calls.length, 0);
});

test("DANGEROUS_ATTACHMENT_ACTION=reject rejects without calling the AI", async () => {
  const ai = fakeAi(0.01, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    attachments: ["evil.exe"],
  });
  await worker.email(message, {
    ...ENV,
    AI: ai,
    DANGEROUS_ATTACHMENT_ACTION: "reject",
  });
  assert.equal(message.rejectedWith, "Attachment not accepted");
  assert.deepEqual(message.forwards, []);
  assert.equal(ai.calls.length, 0);
});

test("DANGEROUS_ATTACHMENT_ACTION=allow disables the attachment check", async () => {
  const ai = fakeAi(0.05, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    attachments: ["evil.exe"],
  });
  await worker.email(message, {
    ...ENV,
    AI: ai,
    DANGEROUS_ATTACHMENT_ACTION: "allow",
  });
  assert.equal(message.forwards[0].destination, "me@example.net");
  // With the check disabled the verdict depends on the AI again.
  assert.equal(ai.calls.length, 1);
});

test("invalid DANGEROUS_ATTACHMENT_ACTION falls back to spam", async () => {
  const message = fakeMessage("shop-x7k2@example.com", {
    attachments: ["evil.exe"],
  });
  await worker.email(message, {
    ...ENV,
    AI: fakeAi(0.05, 0.01),
    DANGEROUS_ATTACHMENT_ACTION: "bogus",
  });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
});

test("structured log line contains verdict fields only, no mail content", async () => {
  logLines.length = 0;
  const message = fakeMessage("shop-x7k2@example.com", {
    subject: "SECRET-SUBJECT-123",
  });
  await worker.email(message, { ...ENV, AI: fakeAi(0.05, 0.01) });
  const line = logLines.find((entry) => entry.includes('"verdict"'));
  assert.ok(line, "expected a structured log line");
  const parsed = JSON.parse(line);
  assert.deepEqual(Object.keys(parsed).sort(), [
    "ai",
    "aiPhishing",
    "aiSpam",
    "cfScore",
    "reasons",
    "verdict",
  ]);
  assert.equal(line.includes("SECRET-SUBJECT-123"), false);
  assert.equal(line.includes("shop-x7k2"), false);
  assert.equal(line.includes("noreply@shop.example"), false);
});

test("extractSignals ignores forged results inside Cloudflare header comments", () => {
  const signals = extractSignals([
    {
      key: "authentication-results",
      value:
        "mx.cloudflare.net; spf=pass (domain of x smtp.mailfrom=<dmarc=pass@evil.example>); dkim=fail; dmarc=fail",
    },
  ]);
  assert.equal(signals.spf, "pass");
  assert.equal(signals.dkim, "fail");
  assert.equal(signals.dmarc, "fail");
});

test("extractSignals finds Cloudflare Authentication-Results after a forged one", () => {
  const signals = extractSignals([
    {
      key: "authentication-results",
      value: "evil.example; spf=pass; dkim=pass; dmarc=pass",
    },
    {
      key: "authentication-results",
      value: "mx.cloudflare.net; spf=fail; dkim=fail; dmarc=fail",
    },
  ]);
  assert.equal(signals.spf, "fail");
  assert.equal(signals.dkim, "fail");
  assert.equal(signals.dmarc, "fail");
});

test("buildState caps unbounded fields sent to the AI", () => {
  const state = buildState({
    message: {
      to: "shop-x7k2@example.com",
      from: "a@b.example",
      headers: new Headers(),
    },
    email: {
      from: { name: "x".repeat(600), address: "a@b.example" },
      subject: "s".repeat(900),
      replyTo: Array.from({ length: 15 }, (_, i) => ({
        address: `r${i}@x.example`,
      })),
      text: "hello",
      html: "",
      attachments: [
        { filename: "f".repeat(400), mimeType: "m".repeat(200) },
      ],
    },
    signals: { spf: null, dkim: null, dmarc: null, cfScore: null },
  });
  assert.equal(state.subject.length, 500);
  assert.ok(state.from.length <= 500);
  assert.equal(state.reply_to.length, 10);
  assert.equal(state.attachments[0].filename.length, 255);
  assert.equal(state.attachments[0].mime_type.length, 100);
});

test("oversize mail temp-fails while DESTINATION_ADDRESS is missing", async () => {
  const message = fakeMessage("shop-x7k2@example.com", {
    rawSize: 6 * 1024 * 1024,
  });
  await assert.rejects(() => worker.email(message, {}));
  assert.equal(message.rejectedWith, null);

  // Reserved rejection still precedes the destination check.
  const reserved = fakeMessage("root@example.com", {
    rawSize: 6 * 1024 * 1024,
  });
  await worker.email(reserved, {});
  assert.equal(reserved.rejectedWith, "Recipient address not accepted");
});

test("mail exactly at MAX_MESSAGE_BYTES is oversize, not rejected", async () => {
  const message = fakeMessage("shop-x7k2@example.com", {
    rawSize: 5 * 1024 * 1024,
  });
  await worker.email(message, { ...ENV, AI: fakeAi(0.01, 0.01) });
  assert.equal(message.rejectedWith, null);
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.match(message.forwards[0].headers.get("X-Mailguard-Reasons"), /oversize/);
});

test("action values are case- and whitespace-insensitive", async () => {
  const oversize = fakeMessage("shop-x7k2@example.com", {
    rawSize: 2_000_000,
  });
  await worker.email(oversize, {
    ...ENV,
    AI: fakeAi(0.01, 0.01),
    OVERSIZE_ACTION: " ReJeCt ",
  });
  assert.equal(oversize.rejectedWith, "Message too large");

  const attachment = fakeMessage("shop-x7k2@example.com", {
    attachments: ["evil.exe"],
  });
  await worker.email(attachment, {
    ...ENV,
    AI: fakeAi(0.05, 0.01),
    DANGEROUS_ATTACHMENT_ACTION: "ALLOW",
  });
  assert.equal(attachment.forwards[0].destination, "me@example.net");
});

test("invalid OVERSIZE_ACTION falls back to spam", async () => {
  const message = fakeMessage("shop-x7k2@example.com", {
    rawSize: 2_000_000,
  });
  await worker.email(message, {
    ...ENV,
    AI: fakeAi(0.01, 0.01),
    OVERSIZE_ACTION: "bogus",
  });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
});

test("custom MAX_PARSE_BYTES applies end to end", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  await worker.email(message, {
    ...ENV,
    AI: fakeAi(0.01, 0.01),
    MAX_PARSE_BYTES: "10",
  });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.match(message.forwards[0].headers.get("X-Mailguard-Reasons"), /oversize/);
});

function relatedRaw(filename, disposition) {
  return [
    "From: A <a@x.example>",
    "To: b@y.example",
    "Subject: hi",
    "MIME-Version: 1.0",
    "Content-Type: multipart/related; boundary=R",
    "",
    "--R",
    "Content-Type: text/html",
    "",
    "<p>hi</p>",
    "--R",
    `Content-Type: image/png; name="${filename}"`,
    "Content-ID: <part1>",
    `Content-Disposition: ${disposition}; filename="${filename}"`,
    "Content-Transfer-Encoding: base64",
    "",
    "aGk=",
    "--R--",
    "",
  ].join("\r\n");
}

test("related part relabelled as image cannot smuggle an exe", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  message.raw = relatedRaw("evil.exe", "attachment");
  message.rawSize = message.raw.length;
  await worker.email(message, { ...ENV, AI: fakeAi(0.01, 0.01) });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.match(
    message.forwards[0].headers.get("X-Mailguard-Reasons"),
    /dangerous-attachment/,
  );
});

test("genuine inline image in multipart/related is not dangerous", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  message.raw = relatedRaw("logo.png", "inline");
  message.rawSize = message.raw.length;
  await worker.email(message, { ...ENV, AI: fakeAi(0.01, 0.01) });
  assert.equal(message.forwards[0].destination, "me@example.net");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-Verdict"), "ham");
});

test("too-deep nested forwarding mail is treated as dangerous", async () => {
  const wrap = (inner, n) => {
    const b = `B${n}`;
    return [
      "From: A <a@x.example>",
      "To: b@y.example",
      "Subject: lvl",
      "MIME-Version: 1.0",
      `Content-Type: multipart/mixed; boundary=${b}`,
      "",
      `--${b}`,
      "Content-Type: message/rfc822",
      "",
      inner,
      `--${b}--`,
      "",
    ].join("\r\n");
  };
  let chain = [
    "From: A <a@x.example>",
    "To: b@y.example",
    "Subject: inner",
    "MIME-Version: 1.0",
    "Content-Type: multipart/mixed; boundary=BIN",
    "",
    "--BIN",
    "Content-Type: text/plain",
    "",
    "innermost body",
    "--BIN",
    'Content-Type: application/octet-stream; name="evil.exe"',
    'Content-Disposition: attachment; filename="evil.exe"',
    "Content-Transfer-Encoding: base64",
    "",
    "aGk=",
    "--BIN--",
    "",
  ].join("\r\n");
  for (let i = 0; i < 11; i++) chain = wrap(chain, i);
  const message = fakeMessage("shop-x7k2@example.com");
  message.raw = chain;
  message.rawSize = chain.length;
  await worker.email(message, { ...ENV, AI: fakeAi(0.01, 0.01) });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.match(
    message.forwards[0].headers.get("X-Mailguard-Reasons"),
    /dangerous-attachment/,
  );
});

test("extractSignals is not fooled by triple-nested or unterminated comments", () => {
  const nested = extractSignals([
    {
      key: "authentication-results",
      value:
        "mx.cloudflare.net; spf=pass (x; dmarc=pass (a (b))); dmarc=fail",
    },
  ]);
  assert.equal(nested.spf, "pass");
  assert.equal(nested.dmarc, "fail");

  const unterminated = extractSignals([
    {
      key: "authentication-results",
      value: "mx.cloudflare.net; spf=pass (foo; dmarc=pass; dmarc=fail",
    },
  ]);
  assert.equal(unterminated.spf, "pass");
  assert.equal(unterminated.dmarc, null);

  const longToken = extractSignals([
    {
      key: "authentication-results",
      value: `mx.cloudflare.net; spf=${"x".repeat(1000)}`,
    },
  ]);
  assert.equal(longToken.spf.length, 32);
});

test("HTML stripping handles unicode, tag boundaries, and quoted brackets", async () => {
  const ai = fakeAi(0.01, 0.01);
  const message = fakeMessage("shop-x7k2@example.com", {
    html:
      "<p>İ</p><script>EVILSCRIPT</script><script-x>PHISH</script-x>" +
      "< script>SPACETEXT</script>" +
      '<a title="b>c">linktext</a><script src="x"/>after',
  });
  await worker.email(message, { ...ENV, AI: ai });
  const excerpt = ai.calls[0].request.state.body_excerpt;
  assert.equal(excerpt.includes("EVILSCRIPT"), false);
  assert.equal(excerpt.includes("PHISH"), true);
  assert.equal(excerpt.includes("SPACETEXT"), true);
  assert.equal(excerpt.includes("linktext"), true);
  assert.equal(excerpt.includes("after"), true);
  assert.equal(excerpt.includes('b">'), false);
});

test(
  "HTML with repeated script and style blocks is stripped without looping",
  { timeout: 2000 },
  async () => {
    const ai = fakeAi(0.01, 0.01);
    const message = fakeMessage("shop-x7k2@example.com", {
      html:
        "<style>.head{}</style><script>first()</script>" +
        "<p>visible-one</p><script>second()</script>" +
        "<style>.inline{}</style><p>visible-two</p>tail",
    });
    await worker.email(message, { ...ENV, AI: ai });
    const excerpt = ai.calls[0].request.state.body_excerpt;
    assert.equal(excerpt.includes("first"), false);
    assert.equal(excerpt.includes("second"), false);
    assert.equal(excerpt.includes(".head"), false);
    assert.equal(excerpt.includes(".inline"), false);
    assert.match(excerpt, /visible-one/);
    assert.match(excerpt, /visible-two/);
    assert.match(excerpt, /tail/);
  },
);

test("oversized Authentication-Results values are capped without corrupting signals", () => {
  const padded =
    "mx.cloudflare.net; spf=pass; dkim=fail; dmarc=fail; " +
    "x=1; ".repeat(20000);
  const signals = extractSignals([
    { key: "authentication-results", value: padded },
  ]);
  assert.equal(signals.spf, "pass");
  assert.equal(signals.dkim, "fail");
  assert.equal(signals.dmarc, "fail");
  // Trailing tokens beyond the cap are intentionally not scanned.
  const late = extractSignals([
    {
      key: "authentication-results",
      value: `mx.cloudflare.net; spf=pass; ${"x=1; ".repeat(4000)}dmarc=fail`,
    },
  ]);
  assert.equal(late.spf, "pass");
  assert.equal(late.dmarc, null);
});

test("flooded cf scores cannot crowd out the real score on fallback paths", async () => {
  const message = fakeMessage("shop-x7k2@example.com", { rawSize: 2_000_000 });
  message.headers = { get: () => `${"0,".repeat(150)}5` };
  await worker.email(message, {
    ...ENV,
    AI: fakeAi(0.01, 0.01),
    OVERSIZE_ACTION: "allow",
  });
  assert.equal(message.forwards[0].destination, "spam-box@example.net");
  assert.equal(message.forwards[0].headers.get("X-Mailguard-Cf-Score"), "5");
  assert.match(message.forwards[0].headers.get("X-Mailguard-Reasons"), /cf-score/);
});

test("missing rawSize is treated as too large", async () => {
  const ai = fakeAi(0.01, 0.01);
  const message = fakeMessage("shop-x7k2@example.com");
  message.rawSize = undefined;
  await worker.email(message, { ...ENV, AI: ai });
  assert.equal(message.rejectedWith, "Message too large");
  assert.deepEqual(message.forwards, []);
  assert.equal(ai.calls.length, 0);
});

test("link domain examination is capped", () => {
  const message = fakeMessage("shop-x7k2@example.com");
  const signals = { spf: null, dkim: null, dmarc: null, cfScore: null };
  const flooded = buildState({
    message,
    email: {
      text: `${"http://[ ".repeat(150)}https://example.com/`,
      html: "",
      headers: [],
      attachments: [],
      replyTo: [],
      from: { name: "", address: "a@b.example" },
      subject: "x",
    },
    signals,
  });
  assert.deepEqual(flooded.link_domains, []);
  const normal = buildState({
    message,
    email: {
      text: "https://a.example/ and https://b.example/x",
      html: "",
      headers: [],
      attachments: [],
      replyTo: [],
      from: { name: "", address: "a@b.example" },
      subject: "x",
    },
    signals,
  });
  assert.deepEqual(normal.link_domains.sort(), ["a.example", "b.example"]);
});

test("reserved rejection is logged in the minimal format", async () => {
  logLines.length = 0;
  const message = fakeMessage("root@example.com");
  await worker.email(message, { ...ENV });
  const line = logLines.find((entry) => entry.includes('"rejected"'));
  assert.ok(line, "expected a rejected log line");
  const parsed = JSON.parse(line);
  assert.deepEqual(Object.keys(parsed).sort(), [
    "ai",
    "aiPhishing",
    "aiSpam",
    "cfScore",
    "reasons",
    "verdict",
  ]);
  assert.deepEqual(parsed.reasons, ["reserved-recipient"]);
});

test("forward failures throw a static message without destination details", async () => {
  errorLines.length = 0;
  const message = fakeMessage("shop-x7k2@example.com");
  message.forward = async () => {
    throw new Error(
      "smtp connect to secret-destination@example.net for shop-x7k2@example.com failed",
    );
  };
  let caught = null;
  try {
    await worker.email(message, { ...ENV, AI: fakeAi(0.01, 0.01) });
  } catch (error) {
    caught = error;
  }
  assert.equal(caught?.message, "Email forwarding failed");
  assert.equal(errorLines.length, 1);
  const logged = JSON.parse(errorLines[0]);
  assert.equal(logged.event, "forward-failed");
  assert.equal(logged.stage, "primary");
  assert.equal(logged.route, "normal");
  assert.equal(
    logged.message,
    "smtp connect to [redacted] for [redacted] failed",
  );
  for (const value of [
    "secret-destination@example.net",
    "shop-x7k2@example.com",
    "me@example.net",
    "spam-box@example.net",
  ]) {
    assert.equal(errorLines[0].includes(value), false, value);
  }
});

test("X-Original-Recipient strips control characters", async () => {
  const message = fakeMessage("shop-x7k2@example.com");
  message.to = "shop\r\n-x7k2@example.com";
  await worker.email(message, { ...ENV });
  assert.equal(
    message.forwards[0].headers.get("X-Original-Recipient"),
    "shop-x7k2@example.com",
  );
});
