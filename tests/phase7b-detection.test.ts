import test from "node:test";
import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import fc from "fast-check";
import {
  contentSignals,
  imitates,
  imitatesBrand,
  displayBrands,
  mixedScriptLabel,
  oauthConsentLink,
  threadHeaders,
} from "../lib/analysis/signals";
import { runDeterministicChecks } from "../lib/analysis/deterministic";
import { analyzeMetadata } from "../lib/basic/engine";
import { captureHeaders } from "../lib/headers-core";
import { METADATA_HEADERS } from "../lib/gmail/metadata-core";

/* Phase 7b detection rules (checks-1.1.0, risk-1.5.0): unit, negative, and property tests. */

const ids = (subject: string, body: string) =>
  contentSignals(subject, body).map((item) => item.checkId);

test("look-alike domains: typo, homograph, other ending, and service-word combinations; never the real domain or its subdomains", () => {
  const ref = "tailspingroup.example";
  for (const host of [
    "tailspingrooup.example",
    "tailsipngroup.example",
    "tailspin-group.example",
    "tailspingroup.co.example",
    "portal-tailspingroup.example",
    "tailspingroup-secure.example",
    "xn--tilspingroup-7nk.example",
  ])
    assert(imitates(host, ref), host);
  for (const host of [
    "tailspingroup.example",
    "mail.tailspingroup.example",
    "contoso.example",
    "tailwind.example",
  ])
    assert.equal(imitates(host, ref), null, host);
});

test("display-name brands: the brand's own domains pass; typos, homographs, and security-word combinations are flagged", () => {
  const brands = displayBrands("Relecloud Bank Security");
  assert(brands.includes("relecloudbank"));
  for (const own of [
    "relecloudbank.example",
    "alerts.relecloudbank.example",
    "relecloud-bank.example",
    "relecloud.example",
  ])
    assert.equal(imitatesBrand(own, brands), null, own);
  for (const fake of [
    "re1ecloudbank.example",
    "relecloudbnak.example",
    "relecloudbank-verify.example",
    "relecloudbank-secure.example",
  ])
    assert(imitatesBrand(fake, brands), fake);
  // Apostrophes and generic words do not create false matches.
  assert.equal(
    imitatesBrand("margiestravel.example", displayBrands("Margie's Travel")),
    null,
  );
  assert.equal(
    imitatesBrand(
      "fabrikam-logistics.example",
      displayBrands("Fabrikam Logistics"),
    ),
    null,
  );
  assert(mixedScriptLabel("xn--nrthwindbank-4fk.example"));
  assert.equal(
    mixedScriptLabel("xn--mgbh0fb.example"),
    null,
    "pure Arabic IDN",
  );
});

test("payment redirection and payroll diversion in English, Arabic, and mixed text", () => {
  assert(
    ids(
      "Updated bank details",
      "Please send all outstanding invoices to our new account. IBAN: GB12 3456 7890 1234 56.",
    ).includes("content.payment_redirection"),
  );
  assert(
    ids(
      "تغيير الحساب البنكي",
      "يرجى تحويل جميع المدفوعات القادمة إلى الآيبان الجديد SA12 3456 7890 1234 5678 90.",
    ).includes("content.payment_redirection"),
  );
  assert(
    ids(
      "Payment - تحديث",
      "الدفع لهذا الطلب على الحساب الثاني (DE12 3456 7890 1234 5678 90) لأن الحساب الرئيسي under review.",
    ).includes("content.payment_redirection"),
  );
  assert(
    ids(
      "Direct deposit",
      "Please switch my salary to my new account before payroll runs.",
    ).includes("content.payroll_diversion"),
  );
  assert(
    ids(
      "تغيير حساب الراتب",
      "أرغب بإيداع راتب هذا الشهر في حسابي الجديد.",
    ).includes("content.payroll_diversion"),
  );
});

test("BEC, gift cards, and card-data requests in English and Arabic", () => {
  assert(
    ids(
      "Quick favour",
      "I'm in a meeting and can't talk. Please arrange a wire transfer to the new supplier today.",
    ).includes("content.bec_request"),
  );
  assert(
    ids(
      "دفعة مطلوبة",
      "يرجى ترتيب حوالة اليوم لمورد جديد. لا أستطيع الرد على المكالمات، وأبقِ الموضوع سرياً.",
    ).includes("content.bec_request"),
  );
  assert(
    ids("طلب", "أحتاج منك شراء بطاقات هدايا وإرسال الأكواد لي.").includes(
      "content.gift_card_request",
    ),
  );
  assert(
    ids("تنبيه", "يرجى تأكيد هويتك وبيانات بطاقتك لتجنب الإيقاف.").includes(
      "content.card_data_request",
    ),
  );
});

test("legitimate wording is not flagged: advice, receipts, notices, delivery times, password resets", () => {
  const benign: [string, string][] = [
    [
      "Payroll cutoff",
      "Changes to bank details can only be made by you in the HR portal. HR will never ask for bank details by email.",
    ],
    [
      "Remittance advice",
      "We have paid 12,000.00 for invoices 1001 and 2002 to your account on file.",
    ],
    [
      "Invoice available",
      "Payment terms: net 30, to the account already on file.",
    ],
    [
      "Payslip",
      "Your payslip is available. Salary will be credited on the 25th.",
    ],
    [
      "مستفيد جديد",
      "تمت إضافة مستفيد جديد. لن نطلب منك كلمة المرور أو رمز التحقق أبداً.",
    ],
    ["شحنتك", "سيصل طلبك خلال 4 أيام عمل."],
    [
      "Reset your password",
      "If you did not request a password reset, ignore this email.",
    ],
    [
      "Transfer completed",
      "Your transfer to the saved beneficiary was completed today.",
    ],
    [
      "Team lunch",
      "Can you book a table for today? I'm in a meeting until noon.",
    ],
  ];
  for (const [subject, body] of benign)
    assert.deepEqual(ids(subject, body), [], `${subject}: ${body}`);
});

test("OAuth consent links: broad mailbox scope to a foreign redirect is flagged; ordinary sign-in links are not", () => {
  assert(
    oauthConsentLink(
      "https://login.idp.example/oauth2/v2.0/authorize?client_id=abc&scope=Mail.Read%20offline_access&redirect_uri=https%3A%2F%2Fevil.example%2Fcb",
    ),
  );
  assert.equal(
    oauthConsentLink(
      "https://login.idp.example/oauth2/authorize?client_id=abc&scope=openid%20profile&redirect_uri=https%3A%2F%2Fevil.example%2Fcb",
    ),
    null,
    "narrow scope",
  );
  assert.equal(
    oauthConsentLink(
      "https://login.idp.example/oauth2/authorize?client_id=abc&scope=Mail.Read&redirect_uri=https%3A%2F%2Fapp.idp.example%2Fcb",
    ),
    null,
    "redirect stays with the provider",
  );
  assert.equal(oauthConsentLink("https://app.example/settings/apps"), null);
});

test("fake replies are judged only when the capture includes thread headers", () => {
  const old = captureHeaders([{ name: "Subject", value: "RE: PO 4471" }]);
  assert.equal(threadHeaders(old), null, "older metadata capture: unknown");
  const reply = (extra: { name: string; value: string }[]) =>
    runDeterministicChecks({
      sender: "a@b.example",
      replyTo: null,
      subject: "RE: PO 4471",
      body: "",
      links: [],
      attachments: [],
      headers: {},
      rawHeaders: captureHeaders([
        { name: "MIME-Version", value: "1.0" },
        ...extra,
      ]),
    }).findings.map((item) => item.checkId);
  assert(reply([]).includes("thread.reply_without_thread_headers"));
  assert(
    !reply([{ name: "In-Reply-To", value: "<x@b.example>" }]).includes(
      "thread.reply_without_thread_headers",
    ),
  );
  assert(METADATA_HEADERS.includes("In-Reply-To"));
  assert(METADATA_HEADERS.includes("MIME-Version"));
});

test("Basic Analysis stays metadata-only: it flags a sender imitating the recipient's domain from headers alone", () => {
  const result = analyzeMetadata({
    sender: '"Finance" <ceo@tailspingrouup.example>',
    replyTo: null,
    subject: "Confidential",
    selectedHeaders: {},
    rawHeaders: captureHeaders([
      { name: "From", value: "ceo@tailspingrouup.example" },
      { name: "To", value: "staff@tailspingroup.example" },
    ]),
    lookups: { senderIp: null, results: [] },
  });
  assert(
    result.findings.some((item) => item.key === "identity:sender_lookalike"),
  );
  assert.notEqual(result.classification, "LOW_RISK");
  // The input type has no body, links, or attachments at all.
  assert(result.notChecked.some((item) => /body/i.test(item)));
});

test("properties: the new rules never throw and stay fast on hostile input", () => {
  const hostile = fc.oneof(
    fc.string({ maxLength: 3000 }),
    fc.string({ unit: "grapheme", maxLength: 800 }),
    fc.constantFrom(
      "iban ".repeat(5000),
      "حساب جديد ".repeat(4000),
      `${"a-".repeat(3000)}b.example`,
      "xn--" + "a".repeat(60) + ".example",
    ),
  );
  fc.assert(
    fc.property(hostile, hostile, (a, b) => {
      const start = performance.now();
      contentSignals(a, b);
      imitates(a, b);
      imitatesBrand(a, displayBrands(b));
      oauthConsentLink(a);
      assert(performance.now() - start < 500);
    }),
    { numRuns: 300, seed: 20261201 },
  );
});
