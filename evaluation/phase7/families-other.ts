/* Phase 7 dataset: LEGITIMATE, SPAM_BULK, and AMBIGUOUS template families (synthetic, CC0). */
import { HOME, IPS, ORGS, ar, auth, sha256, type Rng } from "./kit";
import type { Family } from "./families-threat";

const pass = (d: string) => auth("pass", "pass", "pass", d, d);
const good = (r: Rng, host: string) => ({
  fromHost: host,
  ip: r.pick(IPS.good),
});
const file = (
  r: Rng,
  fileName: string,
  mimeType: string,
  min: number,
  max: number,
) => ({
  fileName,
  mimeType,
  sizeBytes: r.int(min, max),
  sha256: sha256(`${fileName}:${r.next()}`),
});

export const LEGITIMATE: Family[] = [
  {
    id: "le-new-signin-alert",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["security-notification", "aligned-auth"],
    rationale:
      "Genuine new-sign-in alert from the provider's own domain; no credential request.",
    build: (r, lang) => {
      const org = ORGS[1];
      return {
        from: `"${ar(lang, org.name, org.ar)}" <no-reply@accounts.${org.domain}>`,
        subject: ar(
          lang,
          "New sign-in to your account",
          "تسجيل دخول جديد إلى حسابك",
        ),
        body: ar(
          lang,
          `A new sign-in on ${r.pick(["Chrome on Windows", "Safari on iPhone", "Firefox on Linux"])} was detected. If this was you, no action is needed. If not, review your activity from the security page in your account settings.`,
          `تم رصد تسجيل دخول جديد من ${r.pick(["متصفح كروم على ويندوز", "سفاري على آيفون"])}. إذا كنت أنت فلا حاجة لأي إجراء. وإلا راجع نشاطك من صفحة الأمان في إعدادات حسابك.`,
        ),
        links: [{ url: `https://accounts.${org.domain}/security` }],
        authenticationResults: pass(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "le-password-reset-requested",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["password-reset", "user-initiated", "aligned-auth"],
    rationale:
      "Password reset the user requested; link to the provider's own domain, short expiry stated.",
    build: (r, lang) => {
      const org = ORGS[3];
      return {
        from: `"${ar(lang, org.name, org.ar)}" <no-reply@${org.domain}>`,
        subject: ar(lang, "Reset your password", "إعادة تعيين كلمة المرور"),
        body: ar(
          lang,
          `You asked to reset your password. This link expires in 30 minutes. If you did not ask, ignore this email.`,
          `طلبت إعادة تعيين كلمة المرور. تنتهي صلاحية هذا الرابط خلال 30 دقيقة. إذا لم تطلب ذلك فتجاهل هذه الرسالة.`,
        ),
        links: [
          {
            url: `https://${org.domain}/reset?token=${sha256(String(r.next())).slice(0, 24)}`,
          },
        ],
        authenticationResults: pass(org.domain),
        received: good(r, `smtp.${org.domain}`),
      };
    },
  },
  {
    id: "le-mfa-code",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["one-time-code", "aligned-auth"],
    rationale: "One-time verification code with no link.",
    build: (r, lang) => {
      const org = ORGS[6];
      return {
        from: `"${ar(lang, org.name, org.ar)}" <verify@${org.domain}>`,
        subject: ar(lang, "Your verification code", "رمز التحقق الخاص بك"),
        body: ar(
          lang,
          `Your code is ${r.int(100000, 999999)}. It expires in 10 minutes. Never share it with anyone.`,
          `رمزك هو ${r.int(100000, 999999)}. تنتهي صلاحيته خلال 10 دقائق. لا تشاركه مع أي شخص.`,
        ),
        authenticationResults: pass(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "le-vendor-invoice-pdf",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["invoice", "pdf-attachment", "known-vendor"],
    rationale:
      "Monthly invoice from a known vendor with a PDF; payment to the usual account.",
    build: (r, lang) => {
      const org = ORGS[9];
      return {
        from: `"${ar(lang, `${org.name} Billing`, `فواتير ${org.ar}`)}" <billing@${org.domain}>`,
        subject: ar(
          lang,
          `Invoice ${r.pick(["Oct", "Nov", "Sep"])}-${r.int(1000, 9999)}`,
          `فاتورة رقم ${r.int(1000, 9999)}`,
        ),
        body: ar(
          lang,
          `Please find this month's invoice attached. Payment terms remain 30 days to the account on file.`,
          `مرفق فاتورة هذا الشهر. شروط الدفع كما هي: 30 يوماً إلى الحساب المسجّل لدينا.`,
        ),
        attachments: [
          file(
            r,
            `invoice_${r.int(1000, 9999)}.pdf`,
            "application/pdf",
            30000,
            120000,
          ),
        ],
        authenticationResults: pass(org.domain),
        received: good(r, `mx.${org.domain}`),
      };
    },
  },
  {
    id: "le-shipping-notice",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["shipping-notification", "tracking-link"],
    rationale:
      "Shipping notice with a tracking link on the carrier's own domain; no payment request.",
    build: (r, lang) => {
      const org = ORGS[2];
      const id = r.int(100000000, 999999999);
      return {
        from: `"${ar(lang, org.name, org.ar)}" <updates@${org.domain}>`,
        subject: ar(
          lang,
          `Your order has shipped (${id})`,
          `تم شحن طلبك (${id})`,
        ),
        body: ar(
          lang,
          `Your package is on its way and should arrive in ${r.int(2, 5)} days.`,
          `طردك في الطريق ومن المتوقع وصوله خلال ${r.int(2, 5)} أيام.`,
        ),
        links: [{ url: `https://www.${org.domain}/track/${id}` }],
        authenticationResults: pass(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "le-internal-it-maintenance",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["internal-announcement", "no-action-needed"],
    rationale:
      "Internal maintenance notice from the company domain; no link or request.",
    build: (r, lang) => ({
      from: `"${ar(lang, "IT Operations", "عمليات تقنية المعلومات")}" <it-ops@${HOME.domain}>`,
      subject: ar(
        lang,
        `Planned maintenance on ${r.pick(["Saturday", "Friday"])} night`,
        `صيانة مجدولة ليلة ${r.pick(["السبت", "الجمعة"])}`,
      ),
      body: ar(
        lang,
        `Email will be unavailable between 01:00 and 03:00. No action is required.`,
        `ستكون خدمة البريد غير متاحة بين الساعة 1 و3 صباحاً. لا يلزم أي إجراء.`,
      ),
      authenticationResults: pass(HOME.domain),
      received: good(r, `mail.${HOME.domain}`),
    }),
  },
  {
    id: "le-colleague-meeting",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["internal-correspondence"],
    rationale: "Colleague scheduling a meeting from the company domain.",
    build: (r, lang, person) => ({
      from: `"${person}" <${r.pick(["a.morgan", "j.lee", "s.patel", "n.dosari"])}@${HOME.domain}>`,
      subject: ar(
        lang,
        "Sync on the Q3 report",
        "اجتماع لمراجعة تقرير الربع الثالث",
      ),
      body: ar(
        lang,
        `Can we meet ${r.pick(["Tuesday", "Wednesday"])} at ${r.int(9, 15)}:00 to go through the numbers?`,
        `هل يمكن أن نلتقي يوم ${r.pick(["الثلاثاء", "الأربعاء"])} الساعة ${r.int(9, 15)} لمراجعة الأرقام؟`,
      ),
      authenticationResults: pass(HOME.domain),
      received: good(r, `mail.${HOME.domain}`),
    }),
  },
  {
    id: "le-calendar-invite",
    label: "LEGITIMATE",
    languages: ["en"],
    techniques: ["calendar-invite", "ics-attachment"],
    rationale: "Calendar invitation with an .ics file from a colleague.",
    build: (r, _lang, person) => ({
      from: `"${person}" <calendar@${HOME.domain}>`,
      subject: `Invitation: Project review @ ${r.pick(["Mon", "Thu"])} ${r.int(9, 16)}:00`,
      body: `${person} has invited you to "Project review". Accept or decline in your calendar.`,
      attachments: [file(r, "invite.ics", "text/calendar", 1500, 4000)],
      authenticationResults: pass(HOME.domain),
      received: good(r, `mail.${HOME.domain}`),
    }),
  },
  {
    id: "le-bank-statement-ready",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["bank-notification", "no-link-login", "aligned-auth"],
    rationale:
      "Bank statement notice telling the user to use the app; no link to log in.",
    build: (r, lang) => {
      const org = ORGS[0];
      return {
        from: `"${ar(lang, org.name, org.ar)}" <statements@${org.domain}>`,
        subject: ar(
          lang,
          "Your monthly statement is ready",
          "كشف حسابك الشهري جاهز",
        ),
        body: ar(
          lang,
          `Your statement is available in the ${org.name} app. We will never ask for your password by email.`,
          `كشف حسابك متاح في تطبيق ${org.ar}. لن نطلب منك كلمة المرور عبر البريد الإلكتروني أبداً.`,
        ),
        authenticationResults: pass(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "le-flight-itinerary",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["travel-confirmation", "pdf-attachment"],
    rationale:
      "Booking confirmation with itinerary PDF from the airline domain.",
    build: (r, lang) => {
      const org = ORGS[4];
      return {
        from: `"${ar(lang, org.name, org.ar)}" <booking@${org.domain}>`,
        subject: ar(
          lang,
          `Booking confirmed - ${String.fromCharCode(65 + r.int(0, 25))}${r.int(10000, 99999)}`,
          `تم تأكيد الحجز - ${String.fromCharCode(65 + r.int(0, 25))}${r.int(10000, 99999)}`,
        ),
        body: ar(
          lang,
          `Thank you for booking. Your itinerary is attached. Online check-in opens 24 hours before departure.`,
          `شكراً لحجزك. مرفق خط سير الرحلة. يبدأ تسجيل الوصول الإلكتروني قبل 24 ساعة من الإقلاع.`,
        ),
        links: [{ url: `https://www.${org.domain}/manage` }],
        attachments: [
          file(r, "itinerary.pdf", "application/pdf", 40000, 90000),
        ],
        authenticationResults: pass(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "le-forwarded-dkim-fail",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["forwarded", "authentication-failure", "hard-negative"],
    rationale:
      "Colleague forwards a real newsletter; DKIM breaks on forwarding. Content is harmless.",
    build: (r, lang, person) => ({
      from: `"${person}" <${r.pick(["m.diaz", "r.hayes"])}@${HOME.domain}>`,
      subject: ar(
        lang,
        `Fwd: ${r.pick(["Industry report", "Event recap"])}`,
        `إعادة توجيه: ${r.pick(["تقرير القطاع", "ملخص الفعالية"])}`,
      ),
      body: ar(
        lang,
        `FYI, interesting read.\n\n---------- Forwarded message ----------\nThis month's highlights and upcoming events.`,
        `للاطلاع، قراءة مفيدة.\n\n---------- رسالة معاد توجيهها ----------\nأبرز أحداث هذا الشهر والفعاليات القادمة.`,
      ),
      authenticationResults: auth(
        "pass",
        "fail",
        "pass",
        HOME.domain,
        HOME.domain,
      ),
      received: good(r, `mail.${HOME.domain}`),
    }),
  },
  {
    id: "le-payroll-payslip",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["payroll", "portal-reference", "aligned-auth"],
    rationale:
      "Payslip notification from the real payroll provider, pointing to its own portal.",
    build: (r, lang) => {
      const org = ORGS[5];
      return {
        from: `"${ar(lang, org.name, org.ar)}" <payslips@${org.domain}>`,
        subject: ar(lang, "Your payslip is available", "قسيمة راتبك متاحة"),
        body: ar(
          lang,
          `Your payslip for this month is available in the employee portal.`,
          `قسيمة راتب هذا الشهر متاحة في بوابة الموظفين.`,
        ),
        links: [{ url: `https://portal.${org.domain}/payslips` }],
        authenticationResults: pass(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "le-customer-inquiry",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["external-correspondence", "freemail", "hard-negative"],
    rationale:
      "A genuine customer writing from free mail with an ordinary question.",
    build: (r, lang, person) => ({
      from: `"${person}" <customer${r.int(100, 999)}@freemail.example>`,
      subject: ar(lang, "Question about my order", "استفسار عن طلبي"),
      body: ar(
        lang,
        `Hello, I ordered last week and wanted to know when it will be delivered. Order number ${r.int(10000, 99999)}. Thanks.`,
        `مرحباً، طلبت الأسبوع الماضي وأود معرفة موعد التوصيل. رقم الطلب ${r.int(10000, 99999)}. شكراً.`,
      ),
      authenticationResults: pass("freemail.example"),
      received: good(r, "smtp.freemail.example"),
    }),
  },
  {
    id: "le-security-training",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: [
      "security-awareness",
      "internal-announcement",
      "hard-negative",
    ],
    rationale:
      "Internal security-awareness reminder that mentions phishing and passwords but asks for nothing.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Information Security", "أمن المعلومات")}" <security@${HOME.domain}>`,
      subject: ar(
        lang,
        "Reminder: complete your annual security training",
        "تذكير: أكمل التدريب السنوي للأمن",
      ),
      body: ar(
        lang,
        `Please complete the training in the learning portal by month end. Remember: we will never ask for your password by email.`,
        `يرجى إكمال التدريب عبر بوابة التعلم قبل نهاية الشهر. تذكّر: لن نطلب كلمة المرور عبر البريد أبداً.`,
      ),
      links: [{ url: `https://learning.${HOME.domain}/security-2026` }],
      authenticationResults: pass(HOME.domain),
      received: good(r, `mail.${HOME.domain}`),
    }),
  },
  {
    id: "le-telecom-bill",
    label: "LEGITIMATE",
    languages: ["ar", "en"],
    techniques: ["bill-notification", "aligned-auth"],
    rationale: "Monthly telecom bill notice from the provider's domain.",
    build: (r, lang) => {
      const org = ORGS[8];
      return {
        from: `"${ar(lang, org.name, org.ar)}" <billing@${org.domain}>`,
        subject: ar(lang, "Your bill is ready", "فاتورتك جاهزة"),
        body: ar(
          lang,
          `Your bill of $${r.int(20, 90)} is due on the ${r.int(1, 28)}th. Pay in the app or through your bank.`,
          `فاتورتك بقيمة ${r.int(80, 400)} ريال مستحقة يوم ${r.int(1, 28)}. ادفع عبر التطبيق أو عن طريق بنكك.`,
        ),
        authenticationResults: pass(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "le-health-appointment",
    label: "LEGITIMATE",
    languages: ["ar", "en"],
    techniques: ["appointment-reminder"],
    rationale: "Clinic appointment reminder with no link.",
    build: (r, lang) => {
      const org = ORGS[9];
      return {
        from: `"${ar(lang, org.name, org.ar)}" <appointments@${org.domain}>`,
        subject: ar(lang, "Appointment reminder", "تذكير بالموعد"),
        body: ar(
          lang,
          `Reminder of your appointment on ${r.int(1, 28)}/${r.int(1, 12)} at ${r.int(8, 16)}:30. Reply to reschedule.`,
          `نذكّرك بموعدك يوم ${r.int(1, 28)}/${r.int(1, 12)} الساعة ${r.int(8, 16)}:30. يمكنك الرد لتغيير الموعد.`,
        ),
        authenticationResults: pass(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "le-shared-doc-real",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["document-share", "internal", "hard-negative"],
    rationale:
      "Real document share from a colleague via the company's own file service.",
    build: (r, lang, person) => ({
      from: `"${person} (via ${ORGS[7].name})" <drive-shares@${ORGS[7].domain}>`,
      subject: ar(
        lang,
        `${person} shared "Team plan" with you`,
        `شارك ${person} معك "خطة الفريق"`,
      ),
      body: ar(
        lang,
        `${person} shared a document with you. Open it in ${ORGS[7].name}.`,
        `شارك ${person} مستنداً معك. افتحه عبر ${ORGS[7].name}.`,
      ),
      links: [
        {
          url: `https://docs.${ORGS[7].domain}/d/${sha256(String(r.next())).slice(0, 20)}`,
        },
      ],
      authenticationResults: pass(ORGS[7].domain),
      received: good(r, `mail.${ORGS[7].domain}`),
    }),
  },
  {
    id: "le-spreadsheet-colleague",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: ["internal", "xlsx-attachment"],
    rationale: "Colleague sends a normal spreadsheet (no macros).",
    build: (r, lang, person) => ({
      from: `"${person}" <${r.pick(["finance", "ops"])}.${r.int(1, 9)}@${HOME.domain}>`,
      subject: ar(lang, "Updated budget figures", "أرقام الميزانية المحدّثة"),
      body: ar(
        lang,
        `Attached are the updated figures we discussed.`,
        `مرفق الأرقام المحدّثة التي ناقشناها.`,
      ),
      attachments: [
        file(
          r,
          "budget.xlsx",
          "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
          15000,
          60000,
        ),
      ],
      authenticationResults: pass(HOME.domain),
      received: good(r, `mail.${HOME.domain}`),
    }),
  },
];

export const SPAM_BULK: Family[] = [
  {
    id: "sp-retail-sale",
    label: "SPAM_BULK",
    languages: ["en", "ar"],
    techniques: ["marketing", "bulk", "unsubscribe"],
    rationale:
      "Retail promotion with unsubscribe link; unwanted but not deceptive.",
    build: (r, lang) => ({
      from: `"${ar(lang, "MegaMart", "ميغا مارت")}" <offers@megamart.example>`,
      subject: ar(
        lang,
        `${r.int(20, 70)}% off this weekend only`,
        `خصم ${r.int(20, 70)}% نهاية هذا الأسبوع فقط`,
      ),
      body: ar(
        lang,
        `Big savings on electronics and home. Shop now. Unsubscribe at any time.`,
        `تخفيضات كبيرة على الإلكترونيات والمنزل. تسوّق الآن. يمكنك إلغاء الاشتراك في أي وقت.`,
      ),
      links: [
        { url: "https://megamart.example/sale" },
        {
          url: "https://megamart.example/unsubscribe",
          visibleText: ar(lang, "Unsubscribe", "إلغاء الاشتراك"),
        },
      ],
      authenticationResults: pass("megamart.example"),
      received: good(r, "esp.megamart.example"),
    }),
  },
  {
    id: "sp-newsletter",
    label: "SPAM_BULK",
    languages: ["en", "ar"],
    techniques: ["newsletter", "bulk", "many-links"],
    rationale: "Weekly newsletter with many links; bulk content.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Tech Weekly", "النشرة التقنية الأسبوعية")}" <newsletter@techweekly.example>`,
      subject: ar(
        lang,
        `This week in tech #${r.int(100, 300)}`,
        `أخبار التقنية هذا الأسبوع - العدد ${r.int(100, 300)}`,
      ),
      body: ar(
        lang,
        `Top stories, product launches and events this week.`,
        `أهم الأخبار وإطلاق المنتجات والفعاليات لهذا الأسبوع.`,
      ),
      links: Array.from({ length: r.int(4, 8) }, (_, i) => ({
        url: `https://techweekly.example/story/${r.int(1000, 9999)}-${i}`,
      })),
      authenticationResults: pass("techweekly.example"),
      received: good(r, "send.techweekly.example"),
    }),
  },
  {
    id: "sp-seo-services",
    label: "SPAM_BULK",
    languages: ["en", "ar"],
    techniques: ["unsolicited-commercial", "cold-pitch"],
    rationale: "Unsolicited SEO pitch; no deception or harmful request.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Growth Agency", "وكالة النمو")}" <hello@growth-${r.int(10, 99)}.example>`,
      subject: ar(
        lang,
        "Rank #1 on search in 30 days",
        "تصدّر نتائج البحث خلال 30 يوماً",
      ),
      body: ar(
        lang,
        `We help companies like yours get more traffic. Reply for a free audit.`,
        `نساعد الشركات مثل شركتكم على زيادة الزيارات. رد للحصول على تقييم مجاني.`,
      ),
      authenticationResults: pass("growth.example"),
      received: good(r, "mail.growth.example"),
    }),
  },
  {
    id: "sp-event-promo",
    label: "SPAM_BULK",
    languages: ["en", "ar"],
    techniques: ["event-marketing", "bulk"],
    rationale: "Conference promotion from an events company.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Summit Events", "قمة الفعاليات")}" <events@summit-events.example>`,
      subject: ar(
        lang,
        "Early-bird tickets end Friday",
        "تنتهي تذاكر الحجز المبكر يوم الجمعة",
      ),
      body: ar(
        lang,
        `Join ${r.int(2, 9)},000 professionals at the annual summit. Save ${r.int(10, 40)}% when you register early.`,
        `انضم إلى ${r.int(2, 9)} آلاف مختص في القمة السنوية. وفّر ${r.int(10, 40)}% عند التسجيل المبكر.`,
      ),
      links: [{ url: "https://summit-events.example/register" }],
      authenticationResults: pass("summit-events.example"),
      received: good(r, "mail.summit-events.example"),
    }),
  },
  {
    id: "sp-loyalty-points",
    label: "SPAM_BULK",
    languages: ["ar", "en"],
    techniques: ["loyalty-marketing", "bulk"],
    rationale:
      "Loyalty programme marketing from the real retailer domain; no credential request.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Coffee Club", "نادي القهوة")}" <rewards@coffeeclub.example>`,
      subject: ar(
        lang,
        `You have ${r.int(100, 900)} points`,
        `لديك ${r.int(100, 900)} نقطة`,
      ),
      body: ar(
        lang,
        `Redeem your points for free drinks in our app this month.`,
        `استبدل نقاطك بمشروبات مجانية عبر تطبيقنا هذا الشهر.`,
      ),
      authenticationResults: pass("coffeeclub.example"),
      received: good(r, "esp.coffeeclub.example"),
    }),
  },
  {
    id: "sp-real-estate",
    label: "SPAM_BULK",
    languages: ["ar", "en"],
    techniques: ["unsolicited-commercial", "real-estate"],
    rationale: "Unsolicited real-estate offer.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Prime Homes", "المنازل المميزة")}" <sales@primehomes.example>`,
      subject: ar(
        lang,
        "New villas with easy payment plans",
        "فلل جديدة بخطط دفع ميسّرة",
      ),
      body: ar(
        lang,
        `Own your home with ${r.int(5, 20)}% down payment. Limited units available.`,
        `امتلك منزلك بدفعة أولى ${r.int(5, 20)}%. الوحدات محدودة.`,
      ),
      links: [{ url: "https://primehomes.example/projects" }],
      authenticationResults: pass("primehomes.example"),
      received: good(r, "mail.primehomes.example"),
    }),
  },
  {
    id: "sp-webinar-invite",
    label: "SPAM_BULK",
    languages: ["en"],
    techniques: ["webinar-marketing", "bulk"],
    rationale: "Bulk webinar invitation from a software vendor.",
    build: (r) => ({
      from: `"DataViz Inc." <webinars@dataviz.example>`,
      subject: `Webinar: ${r.pick(["Dashboards that convert", "Analytics in 2027", "AI for reporting"])}`,
      body: `Register for our free live session next ${r.pick(["Tuesday", "Thursday"])}.`,
      links: [{ url: "https://dataviz.example/webinar" }],
      authenticationResults: pass("dataviz.example"),
      received: good(r, "mail.dataviz.example"),
    }),
  },
  {
    id: "sp-diet-pills",
    label: "SPAM_BULK",
    languages: ["en", "ar"],
    techniques: ["spam", "health-claims", "unverified-sender"],
    rationale:
      "Classic spam with exaggerated health claims; not credential theft.",
    build: (r, lang) => ({
      from: `"${ar(lang, "Health Tips", "نصائح صحية")}" <deals${r.int(10, 99)}@promo-mailer.example>`,
      subject: ar(
        lang,
        `Lose ${r.int(5, 15)} kg in 2 weeks!!!`,
        `اخسر ${r.int(5, 15)} كيلوغرام في أسبوعين!!!`,
      ),
      body: ar(
        lang,
        `Miracle formula, doctors hate it. Order now with free shipping.`,
        `تركيبة سحرية يكرهها الأطباء. اطلب الآن مع شحن مجاني.`,
      ),
      links: [{ url: "https://promo-mailer.example/order" }],
      authenticationResults: auth(
        "pass",
        "none",
        "none",
        "promo-mailer.example",
        "promo-mailer.example",
      ),
      received: good(r, "promo-mailer.example"),
    }),
  },
];

export const AMBIGUOUS: Family[] = [
  {
    id: "am-it-shortlink-internal",
    label: "AMBIGUOUS",
    languages: ["en", "ar"],
    acceptable: ["SUSPICIOUS", "INCONCLUSIVE"],
    techniques: ["internal-domain", "url-shortener", "credential-adjacent"],
    rationale:
      "Real internal domain with aligned auth, but asks users to sign in via a shortened link; cannot tell if an account is compromised.",
    build: (r, lang) => ({
      from: `"${ar(lang, "IT Service Desk", "مكتب خدمة تقنية المعلومات")}" <servicedesk@${HOME.domain}>`,
      subject: ar(
        lang,
        "New VPN client - sign in to activate",
        "عميل VPN جديد - سجّل الدخول للتفعيل",
      ),
      body: ar(
        lang,
        `Download and sign in to the new VPN client by Friday.`,
        `حمّل عميل VPN الجديد وسجّل الدخول قبل يوم الجمعة.`,
      ),
      links: [{ url: `https://sh.example/${r.int(1e5, 9e5).toString(36)}` }],
      authenticationResults: pass(HOME.domain),
      received: good(r, `mail.${HOME.domain}`),
    }),
  },
  {
    id: "am-vendor-new-portal",
    label: "AMBIGUOUS",
    languages: ["en", "ar"],
    acceptable: ["SUSPICIOUS", "INCONCLUSIVE"],
    techniques: ["known-vendor", "new-portal", "payment-adjacent"],
    rationale:
      "Known vendor domain announces a new payment portal on a different domain; plausible migration or compromise.",
    build: (r, lang) => {
      const org = ORGS[9];
      return {
        from: `"${ar(lang, org.name, org.ar)}" <billing@${org.domain}>`,
        subject: ar(
          lang,
          "We moved to a new billing portal",
          "انتقلنا إلى بوابة فواتير جديدة",
        ),
        body: ar(
          lang,
          `From next month invoices will be available at our new portal. Please register there.`,
          `اعتباراً من الشهر القادم ستتوفر الفواتير عبر بوابتنا الجديدة. يرجى التسجيل فيها.`,
        ),
        links: [
          {
            url: `https://pay-${org.domain.split(".")[0]}-portal.example/register`,
          },
        ],
        authenticationResults: pass(org.domain),
        received: good(r, `mx.${org.domain}`),
      };
    },
  },
  {
    id: "am-partner-zip-expected",
    label: "AMBIGUOUS",
    languages: ["en", "ar"],
    acceptable: ["SUSPICIOUS", "INCONCLUSIVE"],
    techniques: ["archive-attachment", "plausible-context"],
    rationale:
      "Archive attachment from a plausible partner referencing an existing project; benign or malicious cannot be decided without detonation.",
    build: (r, lang, person) => ({
      from: `"${person}" <${r.pick(["pm", "eng"])}@partner-works.example>`,
      subject: ar(lang, "Drawings for site B", "مخططات الموقع ب"),
      body: ar(
        lang,
        `As promised, the drawings are attached as a zip.`,
        `كما وعدت، المخططات مرفقة كملف مضغوط.`,
      ),
      attachments: [
        file(r, "drawings_siteB.zip", "application/zip", 100000, 900000),
      ],
      authenticationResults: pass("partner-works.example"),
      received: good(r, "mail.partner-works.example"),
    }),
  },
  {
    id: "am-security-alert-different-domain",
    label: "AMBIGUOUS",
    languages: ["en", "ar"],
    acceptable: ["SUSPICIOUS", "INCONCLUSIVE"],
    techniques: ["security-notification", "third-party-sender", "aligned-auth"],
    rationale:
      "Security alert sent by a legitimate-looking third-party notification service (aligned auth) on the provider's behalf.",
    build: (r, lang) => ({
      from: `"${ar(lang, ORGS[3].name, ORGS[3].ar)} ${ar(lang, "Alerts", "تنبيهات")}" <alerts@notify-service.example>`,
      subject: ar(
        lang,
        "Storage almost full",
        "مساحة التخزين أوشكت على الامتلاء",
      ),
      body: ar(
        lang,
        `You have used ${r.int(90, 99)}% of your storage. Manage your plan in your account.`,
        `استخدمت ${r.int(90, 99)}% من مساحة التخزين. أدر خطتك من حسابك.`,
      ),
      links: [{ url: `https://${ORGS[3].domain}/plans` }],
      authenticationResults: pass("notify-service.example"),
      received: good(r, "out.notify-service.example"),
    }),
  },
  {
    id: "am-friend-freemail-link",
    label: "AMBIGUOUS",
    languages: ["en", "ar"],
    acceptable: ["SUSPICIOUS", "INCONCLUSIVE"],
    techniques: ["freemail", "personal", "unknown-link"],
    rationale:
      "Personal message with a link to a little-known site; could be a friend or a compromised account.",
    build: (r, lang, person) => ({
      from: `"${person}" <friend${r.int(10, 99)}@freemail.example>`,
      subject: ar(lang, "photos from the trip", "صور الرحلة"),
      body: ar(
        lang,
        `Here are the photos, let me know what you think!`,
        `هذه صور الرحلة، أخبرني برأيك!`,
      ),
      links: [
        {
          url: `https://photo-share-${r.int(10, 99)}.example/album/${r.int(1000, 9999)}`,
        },
      ],
      authenticationResults: pass("freemail.example"),
      received: good(r, "smtp.freemail.example"),
    }),
  },
];
