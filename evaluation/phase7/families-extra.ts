/* Phase 7 dataset: extra SUSPICIOUS, SPAM_BULK, and AMBIGUOUS families for split diversity (synthetic, CC0). */
import { HOME, IPS, ORGS, ar, auth, lookalike, sha256, type Rng } from "./kit";
import type { Family } from "./families-threat";

const pass = (d: string) => auth("pass", "pass", "pass", d, d);
const good = (r: Rng, host: string) => ({
  fromHost: host,
  ip: r.pick(IPS.good),
});
const bad = (r: Rng, host: string) => ({ fromHost: host, ip: r.pick(IPS.bad) });

export const SUSPICIOUS_EXTRA: Family[] = [
  {
    id: "su-contact-form-relay",
    label: "SUSPICIOUS",
    languages: ["en", "ar"],
    techniques: ["contact-form-abuse", "unknown-link"],
    rationale:
      "Message relayed through the website contact form containing an unknown link.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Website Contact Form", "نموذج التواصل في الموقع")}" <forms@${HOME.domain}>`,
      subject: ar(
        lang,
        "New contact form submission",
        "رسالة جديدة من نموذج التواصل",
      ),
      body: ar(
        lang,
        `Name: Visitor\nMessage: Your site has broken images, see screenshot here.`,
        `الاسم: زائر\nالرسالة: توجد صور لا تعمل في موقعكم، انظر لقطة الشاشة هنا.`,
      ),
      links: [
        {
          url: `https://img-host-${r.int(10, 99)}.example/s/${r.int(1000, 9999)}`,
        },
      ],
      authenticationResults: pass(HOME.domain),
      received: good(r, `mail.${HOME.domain}`),
    }),
  },
  {
    id: "su-callback-number",
    label: "SUSPICIOUS",
    languages: ["en", "ar"],
    techniques: ["callback-pattern", "subscription-renewal", "no-link"],
    rationale:
      "Unexpected renewal notice asking to call a phone number to cancel (possible callback scam), no link.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Subscription Desk", "مكتب الاشتراكات")}" <renewals@subs-desk-${r.int(10, 99)}.example>`,
      subject: ar(
        lang,
        `Your plan renews today for $${r.int(199, 499)}`,
        `سيتجدد اشتراكك اليوم بمبلغ ${r.int(600, 1800)} ريال`,
      ),
      body: ar(
        lang,
        `If you did not authorize this renewal, call +1-555-01${r.int(10, 99)} within 24 hours.`,
        `إذا لم تُصرّح بهذا التجديد، اتصل على الرقم 05550${r.int(10000, 99999)} خلال 24 ساعة.`,
      ),
      authenticationResults: pass("subs-desk.example"),
      received: bad(r, "subs-desk.example"),
    }),
  },
  {
    id: "su-unusual-sender-invoice-link",
    label: "SUSPICIOUS",
    languages: ["en", "ar"],
    techniques: ["invoice-link", "unknown-vendor"],
    rationale:
      "Invoice link from a vendor the company has no record of; could be a real new vendor.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Accounts Receivable", "الحسابات المدينة")}" <ar@supply-${r.int(100, 999)}.example>`,
      subject: ar(
        lang,
        `Invoice ${r.int(1000, 9999)} available`,
        `الفاتورة ${r.int(1000, 9999)} متاحة`,
      ),
      body: ar(
        lang,
        `Your invoice is ready to view online.`,
        `فاتورتك جاهزة للعرض عبر الإنترنت.`,
      ),
      links: [{ url: `https://supply.example/invoice/${r.int(1e5, 9e5)}` }],
      authenticationResults: pass("supply.example"),
      received: good(r, "mail.supply.example"),
    }),
  },
  {
    id: "su-dmarc-none-brand",
    label: "SUSPICIOUS",
    languages: ["en"],
    techniques: ["brand-name-in-display", "no-dmarc", "unrelated-domain"],
    rationale:
      "Display name of a known brand from an unrelated domain without DMARC; no request beyond a link to the brand.",
    build: (r) => {
      const org = r.pick(ORGS);
      return {
        from: `"${org.name}" <info@${lookalike(r, "marketing-hub.example")}>`,
        subject: `${org.name}: important update`,
        body: `We have an important update about your account. Read more on our website.`,
        links: [{ url: `https://www.${org.domain}/updates` }],
        authenticationResults: auth(
          "pass",
          "none",
          "none",
          "marketing-hub.example",
          "marketing-hub.example",
        ),
        received: bad(r, "marketing-hub.example"),
      };
    },
  },
];

export const SPAM_EXTRA: Family[] = [
  {
    id: "sp-crypto-investment",
    label: "SPAM_BULK",
    languages: ["en", "ar"],
    techniques: ["investment-spam", "unrealistic-returns"],
    rationale:
      "Investment spam with unrealistic returns; no credential or payment request in the email.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Smart Invest", "الاستثمار الذكي")}" <news@smartinvest-${r.int(10, 99)}.example>`,
      subject: ar(
        lang,
        `Turn $250 into $${r.int(5, 20)},000`,
        `حوّل 1000 ريال إلى ${r.int(20, 80)} ألف ريال`,
      ),
      body: ar(
        lang,
        `Our members earn every day. Read the success stories on our blog.`,
        `أعضاؤنا يربحون كل يوم. اقرأ قصص النجاح في مدونتنا.`,
      ),
      links: [{ url: "https://smartinvest.example/blog" }],
      authenticationResults: pass("smartinvest.example"),
      received: good(r, "mail.smartinvest.example"),
    }),
  },
  {
    id: "sp-course-promo",
    label: "SPAM_BULK",
    languages: ["ar", "en"],
    techniques: ["education-marketing", "bulk"],
    rationale: "Online course promotion sent in bulk.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Academy Online", "أكاديمية أونلاين")}" <courses@academy-online.example>`,
      subject: ar(
        lang,
        `New course: ${r.pick(["Excel mastery", "Project management"])}`,
        `دورة جديدة: ${r.pick(["احتراف إكسل", "إدارة المشاريع"])}`,
      ),
      body: ar(
        lang,
        `Enroll this week and get a certificate.`,
        `سجّل هذا الأسبوع واحصل على شهادة معتمدة.`,
      ),
      links: [{ url: "https://academy-online.example/courses" }],
      authenticationResults: pass("academy-online.example"),
      received: good(r, "send.academy-online.example"),
    }),
  },
  {
    id: "sp-survey-reward",
    label: "SPAM_BULK",
    languages: ["en"],
    techniques: ["survey-marketing", "bulk"],
    rationale:
      "Market-research survey invitation with a small reward; no sensitive data requested.",
    build: (r) => ({
      from: `"Opinion Panel" <surveys@opinionpanel.example>`,
      subject: `Share your opinion and earn ${r.int(50, 200)} points`,
      body: `Take a ${r.int(5, 15)}-minute survey about shopping habits.`,
      links: [{ url: "https://opinionpanel.example/s/2026" }],
      authenticationResults: pass("opinionpanel.example"),
      received: good(r, "mail.opinionpanel.example"),
    }),
  },
  {
    id: "sp-b2b-list",
    label: "SPAM_BULK",
    languages: ["en", "ar"],
    techniques: ["unsolicited-commercial", "data-list-sales"],
    rationale: "Unsolicited offer to sell contact lists.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Lead Data Co", "شركة بيانات العملاء")}" <sales@leaddata-${r.int(10, 99)}.example>`,
      subject: ar(
        lang,
        "Verified contact lists for your industry",
        "قوائم تواصل موثّقة لقطاعكم",
      ),
      body: ar(
        lang,
        `Get ${r.int(10, 90)},000 verified B2B contacts. Reply for a sample.`,
        `احصل على ${r.int(10, 90)} ألف جهة اتصال موثّقة. رد للحصول على عينة.`,
      ),
      authenticationResults: pass("leaddata.example"),
      received: good(r, "mail.leaddata.example"),
    }),
  },
];

export const AMBIGUOUS_EXTRA: Family[] = [
  {
    id: "am-hr-form-external",
    label: "AMBIGUOUS",
    languages: ["en", "ar"],
    acceptable: ["SUSPICIOUS", "INCONCLUSIVE"],
    techniques: ["internal-sender", "external-form", "personal-data"],
    rationale:
      "Internal HR address asks staff to fill a personal-data form hosted on an external survey service.",
    build: (r, lang) => ({
      from: `"${ar(lang, "HR Team", "فريق الموارد البشرية")}" <hr@${HOME.domain}>`,
      subject: ar(
        lang,
        "Update your emergency contact",
        "حدّث بيانات جهة الاتصال للطوارئ",
      ),
      body: ar(
        lang,
        `Please complete the short form by Thursday.`,
        `يرجى تعبئة النموذج القصير قبل يوم الخميس.`,
      ),
      links: [
        { url: `https://forms-${r.int(10, 99)}.example/f/${r.int(1e5, 9e5)}` },
      ],
      authenticationResults: pass(HOME.domain),
      received: good(r, `mail.${HOME.domain}`),
    }),
  },
  {
    id: "am-courier-redelivery-real-domain",
    label: "AMBIGUOUS",
    languages: ["ar", "en"],
    acceptable: ["SUSPICIOUS", "INCONCLUSIVE"],
    techniques: ["courier", "aligned-auth", "redelivery-link"],
    rationale:
      "Courier redelivery request from the real carrier domain with aligned auth; the user may or may not be expecting a parcel.",
    build: (r, lang) => {
      const org = ORGS[2];
      return {
        from: `"${ar(lang, org.name, org.ar)}" <redelivery@${org.domain}>`,
        subject: ar(
          lang,
          "We missed you - schedule redelivery",
          "لم نتمكن من التوصيل - حدد موعداً جديداً",
        ),
        body: ar(
          lang,
          `We attempted delivery today. Choose a new delivery date.`,
          `حاولنا التوصيل اليوم. اختر موعد توصيل جديداً.`,
        ),
        links: [
          { url: `https://redeliver.${org.domain}/r/${r.int(1e5, 9e5)}` },
        ],
        authenticationResults: pass(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "am-mfa-prompt-unexpected",
    label: "AMBIGUOUS",
    languages: ["en", "ar"],
    acceptable: ["SUSPICIOUS", "INCONCLUSIVE"],
    techniques: ["mfa-notification", "unexpected", "aligned-auth"],
    rationale:
      "Genuine-looking MFA approval notice from the provider the user did not trigger; could be an attack in progress or a stale session.",
    build: (r, lang) => {
      const org = ORGS[1];
      return {
        from: `"${ar(lang, org.name, org.ar)}" <no-reply@accounts.${org.domain}>`,
        subject: ar(
          lang,
          "Sign-in approval requested",
          "طلب الموافقة على تسجيل الدخول",
        ),
        body: ar(
          lang,
          `Someone is trying to sign in. Approve only if it was you. If not, change your password from your account.`,
          `هناك من يحاول تسجيل الدخول. وافق فقط إذا كنت أنت. وإلا غيّر كلمة المرور من حسابك.`,
        ),
        authenticationResults: pass(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
];
