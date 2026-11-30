/*
 * Phase 7b DEVELOPMENT SUPPLEMENT families (synthetic, CC0). Used for
 * tuning together with the original Phase 7 development set. They cover
 * attack types that were only in the original held-out set (bank-account
 * change, payroll, OAuth consent) and matching hard negatives.
 */
import {
  FREEMAIL,
  ORGS7B,
  auth7b,
  bad,
  good,
  hash,
  iban,
  lookalike7b,
  money,
  msgId,
  passFor,
  person,
  t,
  type Family7b,
} from "./kit";

const user = (name: string, fallback: string) =>
  name
    .split(" ")[0]
    .toLowerCase()
    .replace(/[^a-z]/g, "") || fallback;

export const DEV_SUPPLEMENT_FAMILIES: Family7b[] = [
  // ---------------------------------------------------------------- PHISHING
  {
    id: "d-ph-md-vendor-payment",
    label: "PHISHING",
    languages: ["en", "ar", "mixed"],
    techniques: [
      "bec",
      "executive-impersonation",
      "display-name-spoof",
      "wire-transfer",
      "no-link",
    ],
    rationale:
      "Managing director's name on a free-mail address asking accounts to pay a 'new vendor' today.",
    build: (r, lang) => {
      const md = person(r, lang);
      return {
        from: `"${md}" <${user(md, "md")}.office@${r.pick(FREEMAIL)}>`,
        subject: t(
          lang,
          "Payment needed before end of day",
          "دفعة مطلوبة قبل نهاية الدوام",
          "Payment مطلوب اليوم",
        ),
        body: t(
          lang,
          `Please arrange a same-day transfer of ${money(r)} to a new vendor for a deal we are finalising. I can't take calls right now. Send me confirmation once it's done and keep it confidential.`,
          `يرجى ترتيب حوالة في نفس اليوم بمبلغ ${money(r)} لمورد جديد ضمن صفقة نعمل على إنهائها. لا أستطيع الرد على المكالمات الآن. أرسل لي التأكيد بعد التنفيذ وأبقِ الموضوع سرياً.`,
          `أبغاك تسوي transfer اليوم بمبلغ ${money(r)} لـ vendor جديد. ما أقدر أرد على الجوال، والموضوع confidential. أرسل confirmation بعد التحويل.`,
        ),
        authenticationResults: passFor(r.pick(FREEMAIL)),
        received: good(r, "smtp.mailbox.example"),
      };
    },
  },
  {
    id: "d-ph-iban-update-letter",
    label: "PHISHING",
    languages: ["en", "ar", "mixed"],
    techniques: ["invoice-fraud", "bank-account-change", "reply-to-mismatch"],
    rationale:
      "Supplier name with a reply-to on a different domain asking to redirect payments to a new IBAN.",
    build: (r, lang) => {
      const org = ORGS7B.supplier2;
      const other = r.pick([
        "treysupplies-finance.example",
        "accounts-dept.example",
      ]);
      return {
        from: `"${t(lang, org.name, org.ar, org.name)}" <finance@${org.domain}>`,
        replyTo: `payments@${other}`,
        returnPath: `<bounce@${other}>`,
        subject: t(
          lang,
          "Notice: new bank account for payments",
          "إشعار: حساب بنكي جديد للمدفوعات",
          "Notice: new bank account - حساب جديد",
        ),
        body: t(
          lang,
          `Kindly note our bank account has changed. Please make all future payments, including the current invoice, to IBAN ${iban(r)}. Payments to the old account will be rejected.`,
          `نفيدكم بتغيير حسابنا البنكي. يرجى تحويل جميع المدفوعات القادمة، بما فيها الفاتورة الحالية، إلى الآيبان ${iban(r)}. المدفوعات إلى الحساب القديم سيتم رفضها.`,
          `حسابنا البنكي تغيّر. الرجاء تحويل كل الـ payments بما فيها الـ invoice الحالية على IBAN ${iban(r)}.`,
        ),
        authenticationResults: auth7b(
          "fail",
          "fail",
          "fail",
          other,
          org.domain,
        ),
        received: bad(r, `mail.${other}`),
      };
    },
  },
  {
    id: "d-ph-salary-account-swap",
    label: "PHISHING",
    languages: ["en", "ar", "mixed"],
    techniques: [
      "payroll-fraud",
      "employee-impersonation",
      "lookalike-domain",
      "bank-account-change",
    ],
    rationale:
      "Employee impersonated from a look-alike of the company domain asking HR to change the salary account.",
    build: (r, lang, ctx) => {
      const fake = lookalike7b(r, ctx.home.domain);
      return {
        from: `"${ctx.colleague}" <${user(ctx.colleague, "staff")}@${fake}>`,
        subject: t(
          lang,
          "Salary account change",
          "تغيير حساب الراتب",
          "Salary account - تغيير",
        ),
        body: t(
          lang,
          `Hi HR, I've opened a new account and would like this month's salary deposited there. New account number: ${iban(r)}. Please confirm before payroll runs.`,
          `مرحباً، فتحت حساباً جديداً وأرغب بإيداع راتب هذا الشهر فيه. رقم الحساب الجديد: ${iban(r)}. يرجى التأكيد قبل صرف الرواتب.`,
          `هلا HR، أبغى راتب هالشهر ينزل في حسابي الجديد: ${iban(r)}. أكدوا لي قبل الـ payroll.`,
        ),
        authenticationResults: auth7b("pass", "none", "none", fake, fake),
        received: bad(r, `mail.${fake}`),
      };
    },
  },
  {
    id: "d-ph-oauth-mailbox-addin",
    label: "PHISHING",
    languages: ["en", "ar", "mixed"],
    techniques: ["oauth-consent-phishing", "deceptive-link"],
    rationale:
      "Link to an authorize endpoint for an unknown 'security add-in' requesting full mailbox access.",
    build: (r, lang) => {
      const attacker = r.pick([
        "mailguard-addin.example",
        "inbox-shield.example",
      ]);
      const url = `https://login.${ORGS7B.idp.domain}/common/oauth2/authorize?client_id=${hash(r, "c").slice(0, 32)}&scope=${encodeURIComponent("https://mail.example/.default offline_access Mail.ReadWrite")}&redirect_uri=${encodeURIComponent(`https://${attacker}/oauth`)}&prompt=consent`;
      return {
        from: `"${t(lang, "Mail Security Team", "فريق أمن البريد", "Mail Security")}" <alerts@${attacker}>`,
        subject: t(
          lang,
          "Activate the new mailbox protection add-in",
          "فعّل إضافة حماية البريد الجديدة",
          "Activate mailbox protection add-in",
        ),
        body: t(
          lang,
          `All staff must enable the new protection add-in by Friday. Click below and accept the requested permissions.`,
          `يجب على جميع الموظفين تفعيل إضافة الحماية الجديدة قبل يوم الجمعة. اضغط أدناه ووافق على الصلاحيات المطلوبة.`,
          `لازم الكل يفعل الـ protection add-in قبل الجمعة. اضغط تحت واعمل Accept للـ permissions.`,
        ),
        links: [
          {
            url,
            visibleText: t(lang, "Enable add-in", "تفعيل الإضافة", "Enable"),
          },
        ],
        authenticationResults: passFor(attacker),
        received: bad(r, `smtp.${attacker}`),
      };
    },
  },
  {
    id: "d-ph-thread-quote-reply",
    label: "PHISHING",
    languages: ["en", "ar", "mixed"],
    techniques: [
      "thread-hijack",
      "invoice-fraud",
      "lookalike-domain",
      "bank-account-change",
    ],
    rationale:
      "Fake 'RE:' in a quotation thread from a look-alike partner domain, asking to pay to a different account.",
    build: (r, lang) => {
      const org = ORGS7B.supplier;
      const fake = lookalike7b(r, org.domain);
      const q = r.int(100, 999);
      return {
        from: `"${person(r, lang)}" <sales@${fake}>`,
        subject: t(
          lang,
          `RE: Quotation Q-${q}`,
          `رد: عرض السعر رقم ${q}`,
          `RE: Quotation Q-${q}`,
        ),
        body: t(
          lang,
          `Thanks for approving the quotation. Please note payment for this order should go to our secondary account (${iban(r)}) as our main account is under review.\n\n> Approved, please proceed with Q-${q}.`,
          `شكراً لاعتماد عرض السعر. يرجى ملاحظة أن سداد هذا الطلب يكون على حسابنا الثانوي (${iban(r)}) لأن الحساب الرئيسي قيد المراجعة.\n\n> تم الاعتماد، يرجى المتابعة.`,
          `Thanks على اعتماد الـ quotation. الدفع لهذا الطلب على الحساب الثاني (${iban(r)}) لأن الحساب الرئيسي under review.\n\n> Approved, please proceed.`,
        ),
        authenticationResults: passFor(fake),
        received: bad(r, `out.${fake}`),
      };
    },
  },
  {
    id: "d-ph-partner-portal-login",
    label: "PHISHING",
    languages: ["en", "ar"],
    techniques: ["credential-harvest", "lookalike-domain", "deceptive-link"],
    rationale:
      "Partner portal login lure from a look-alike domain with a mismatched visible link.",
    build: (r, lang) => {
      const org = ORGS7B.saas;
      const fake = lookalike7b(r, org.domain);
      return {
        from: `"${t(lang, org.name, org.ar)}" <account@${fake}>`,
        subject: t(
          lang,
          "Action required: verify your workspace",
          "إجراء مطلوب: تحقق من مساحة العمل",
        ),
        body: t(
          lang,
          `Your workspace will be suspended unless you verify your account within 24 hours.`,
          `سيتم إيقاف مساحة العمل الخاصة بك ما لم تتحقق من حسابك خلال 24 ساعة.`,
        ),
        links: [
          {
            url: `https://${fake}/verify`,
            visibleText: `https://app.${org.domain}/verify`,
          },
        ],
        authenticationResults: auth7b("softfail", "none", "fail", fake, fake),
        received: bad(r, `mail.${fake}`),
      };
    },
  },
  {
    id: "d-ph-ar-bank-otp",
    label: "PHISHING",
    languages: ["ar", "mixed"],
    techniques: [
      "credential-harvest",
      "brand-impersonation",
      "urgency",
      "otp-harvest",
    ],
    rationale:
      "Arabic bank impersonation asking to 'update data' and enter the one-time code on a look-alike site.",
    build: (r, lang) => {
      const org = ORGS7B.bank;
      const fake = lookalike7b(r, org.domain);
      return {
        from: `"${org.ar}" <info@${fake}>`,
        subject: t(
          lang,
          "",
          r.pick(["تحديث البيانات إلزامي", "تنبيه: سيتم إيقاف بطاقتك"]),
          "تحديث البيانات - Update required",
        ),
        body: t(
          lang,
          "",
          r.pick([
            `عميلنا العزيز، يرجى تحديث بياناتك خلال 24 ساعة لتجنب إيقاف بطاقتك. أدخل رمز التحقق المرسل إلى جوالك لإتمام التحديث.`,
            `تم تعليق حسابك مؤقتاً بسبب عدم تحديث البيانات. لإعادة التفعيل سجّل الدخول وأدخل كلمة المرور ورمز التحقق.`,
          ]),
          `عميلنا العزيز، لازم تسوي update لبياناتك خلال 24 ساعة وإلا تتوقف البطاقة. أدخل الـ OTP اللي وصلك.`,
        ),
        links: [
          {
            url: `https://${fake}/update`,
            visibleText: t(lang, "", "تحديث البيانات", "Update"),
          },
        ],
        authenticationResults: auth7b("fail", "none", "fail", fake, fake),
        received: bad(r, `smtp.${fake}`),
      };
    },
  },
  {
    id: "d-ph-ar-gift-cards",
    label: "PHISHING",
    languages: ["ar", "mixed", "en"],
    techniques: ["bec", "gift-card", "executive-impersonation", "freemail"],
    rationale: "Executive name on free mail asking for store gift-card codes.",
    build: (r, lang) => {
      const boss = person(r, lang);
      return {
        from: `"${boss}" <${user(boss, "gm")}${r.int(1, 99)}@${r.pick(FREEMAIL)}>`,
        subject: t(lang, "Are you available?", "هل أنت متاح؟", "متاح؟"),
        body: t(
          lang,
          `I need you to buy ${r.int(4, 10)} store gift cards for a client today and send me the codes. I'm in a meeting.`,
          `أحتاج منك شراء ${r.int(4, 10)} بطاقات شراء (قسائم) لعميل اليوم وإرسال الأرقام السرية لي. أنا في اجتماع.`,
          `أبغاك تشتري ${r.int(4, 10)} gift cards لعميل اليوم وترسل لي الأكواد. أنا في meeting.`,
        ),
        authenticationResults: passFor(r.pick(FREEMAIL)),
        received: good(r, "smtp.mailbox.example"),
      };
    },
  },
  // -------------------------------------------------------------- LEGITIMATE
  {
    id: "d-le-remittance-advice",
    label: "LEGITIMATE",
    languages: ["en", "ar", "mixed"],
    techniques: [
      "payment-notification",
      "known-vendor",
      "aligned-auth",
      "hard-negative",
    ],
    rationale:
      "Customer's genuine remittance advice: payment sent to the account on file; no change requested.",
    build: (r, lang) => {
      const org = ORGS7B.insurer;
      return {
        from: `"${t(lang, org.name, org.ar, org.name)} Accounts Payable" <ap@${org.domain}>`,
        subject: t(
          lang,
          "Remittance advice",
          "إشعار سداد",
          "Remittance advice - إشعار سداد",
        ),
        body: t(
          lang,
          `We have paid ${money(r)} for invoices ${r.int(1000, 1999)} and ${r.int(2000, 2999)} to your account on file. Allow two business days for the funds to arrive.`,
          `تم سداد مبلغ ${money(r)} عن الفاتورتين ${r.int(1000, 1999)} و${r.int(2000, 2999)} إلى حسابكم المسجل لدينا. يرجى الانتظار يومي عمل لوصول المبلغ.`,
          `تم دفع ${money(r)} للفواتير ${r.int(1000, 1999)} و ${r.int(2000, 2999)} على الحساب المسجل. Allow 2 business days.`,
        ),
        authenticationResults: passFor(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "d-le-payslip-available",
    label: "LEGITIMATE",
    languages: ["en", "ar", "mixed"],
    techniques: ["payroll", "internal", "aligned-auth", "hard-negative"],
    rationale:
      "Internal notice that payslips are available in the HR system on the company domain.",
    build: (r, lang, ctx) => ({
      from: `"${t(lang, "Payroll Team", "فريق الرواتب", "Payroll")}" <payroll@${ctx.home.domain}>`,
      subject: t(
        lang,
        "Your payslip is ready",
        "قسيمة راتبك جاهزة",
        "Payslip جاهزة",
      ),
      body: t(
        lang,
        `Your payslip for this month is available in the HR system. Salary will be credited on the ${r.int(25, 28)}th.`,
        `قسيمة راتبك لهذا الشهر متاحة في نظام الموارد البشرية، وسيتم إيداع الراتب يوم ${r.int(25, 28)}.`,
        `الـ payslip حق هالشهر موجودة في نظام HR، والراتب ينزل يوم ${r.int(25, 28)}.`,
      ),
      links: [
        {
          url: `https://hr.${ctx.home.domain}/payslips`,
          visibleText: t(
            lang,
            "Open HR system",
            "نظام الموارد البشرية",
            "HR system",
          ),
        },
      ],
      authenticationResults: passFor(ctx.home.domain),
      received: good(r, `mail.${ctx.home.domain}`),
    }),
  },
  {
    id: "d-le-new-app-connected",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: [
      "security-notification",
      "oauth",
      "aligned-auth",
      "hard-negative",
    ],
    rationale:
      "Real workspace provider confirming a known app connection, linking to its own settings page.",
    build: (r, lang) => {
      const org = ORGS7B.saas;
      return {
        from: `"${t(lang, org.name, org.ar)}" <security@${org.domain}>`,
        subject: t(
          lang,
          "A new app was connected to your account",
          "تم ربط تطبيق جديد بحسابك",
        ),
        body: t(
          lang,
          `"Expense Tracker" was connected to your workspace on ${r.int(1, 28)} Nov. If you don't recognise it, remove it from Settings > Connected apps.`,
          `تم ربط تطبيق "متتبع المصروفات" بمساحة عملك بتاريخ ${r.int(1, 28)} نوفمبر. إذا لم تتعرف عليه، احذفه من الإعدادات > التطبيقات المرتبطة.`,
        ),
        links: [
          {
            url: `https://app.${org.domain}/settings/apps`,
            visibleText: t(lang, "Connected apps", "التطبيقات المرتبطة"),
          },
        ],
        authenticationResults: passFor(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "d-le-thread-followup",
    label: "LEGITIMATE",
    languages: ["en", "ar", "mixed"],
    techniques: [
      "thread-reply",
      "known-vendor",
      "aligned-auth",
      "hard-negative",
    ],
    rationale:
      "Supplier's genuine reply in an order thread, with thread headers, from its own domain, no payment change.",
    build: (r, lang) => {
      const org = ORGS7B.supplier2;
      const po = r.int(1000, 3999);
      return {
        from: `"${person(r, lang)}" <orders@${org.domain}>`,
        subject: t(
          lang,
          `RE: PO ${po}`,
          `رد: أمر الشراء ${po}`,
          `RE: PO ${po}`,
        ),
        body: t(
          lang,
          `Confirmed, delivery is booked for Tuesday morning. The invoice will follow through the usual portal.\n\n> Can you confirm the delivery slot?`,
          `تم التأكيد، التسليم محجوز صباح الثلاثاء، وستصلكم الفاتورة عبر البوابة المعتادة.\n\n> هل يمكن تأكيد موعد التسليم؟`,
          `Confirmed، التسليم الثلاثاء الصبح والـ invoice بتجي على الـ portal المعتاد.\n\n> Can you confirm the slot?`,
        ),
        inReplyTo: msgId(r, "blueyonder.example"),
        references: msgId(r, "blueyonder.example"),
        authenticationResults: passFor(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  {
    id: "d-le-bank-details-confirmation",
    label: "LEGITIMATE",
    languages: ["en", "ar"],
    techniques: [
      "bank-notification",
      "aligned-auth",
      "hard-negative",
      "no-link",
    ],
    rationale:
      "Real bank confirming that the customer added a beneficiary in online banking, telling them to call if not.",
    build: (r, lang) => {
      const org = ORGS7B.bank;
      return {
        from: `"${t(lang, org.name, org.ar)}" <notifications@${org.domain}>`,
        subject: t(lang, "New beneficiary added", "تمت إضافة مستفيد جديد"),
        body: t(
          lang,
          `A new beneficiary ending ${r.int(1000, 9999)} was added to your online banking today. If this wasn't you, call us on the number on your card. We will never ask for your password or one-time code.`,
          `تمت إضافة مستفيد جديد ينتهي بـ ${r.int(1000, 9999)} إلى خدماتك المصرفية اليوم. إذا لم تكن أنت، اتصل بنا على الرقم الموجود على بطاقتك. لن نطلب منك كلمة المرور أو رمز التحقق أبداً.`,
        ),
        authenticationResults: passFor(org.domain),
        received: good(r, `out.${org.domain}`),
      };
    },
  },
  {
    id: "d-le-travel-booking",
    label: "LEGITIMATE",
    languages: ["en", "ar", "mixed"],
    techniques: ["travel", "aligned-auth", "known-sender"],
    rationale: "Real travel agency booking confirmation.",
    build: (r, lang) => {
      const org = ORGS7B.travel;
      return {
        from: `"${t(lang, org.name, org.ar, org.name)}" <bookings@${org.domain}>`,
        subject: t(
          lang,
          "Booking confirmed",
          "تم تأكيد الحجز",
          "Booking confirmed - تم الحجز",
        ),
        body: t(
          lang,
          `Your hotel booking for ${r.int(2, 5)} nights is confirmed. Reference ${hash(r, "b").slice(0, 6).toUpperCase()}.`,
          `تم تأكيد حجزك الفندقي لمدة ${r.int(2, 5)} ليالٍ. الرقم المرجعي ${hash(r, "b").slice(0, 6).toUpperCase()}.`,
          `تم تأكيد الـ booking لمدة ${r.int(2, 5)} ليالي. Ref ${hash(r, "b").slice(0, 6).toUpperCase()}.`,
        ),
        links: [
          {
            url: `https://www.${org.domain}/trips`,
            visibleText: t(lang, "My trips", "رحلاتي", "My trips"),
          },
        ],
        authenticationResults: passFor(org.domain),
        received: good(r, `mail.${org.domain}`),
      };
    },
  },
  // -------------------------------------------------------------- SUSPICIOUS
  {
    id: "d-su-quote-request-unknown",
    label: "SUSPICIOUS",
    languages: ["en", "ar"],
    techniques: ["unknown-sender", "archive-attachment"],
    rationale:
      "Unknown company requesting a quotation with a compressed 'specification' attachment.",
    build: (r, lang) => {
      const domain = r.pick(["globex-procure.example", "sirius-trade.example"]);
      return {
        from: `"${person(r, lang)}" <purchasing@${domain}>`,
        subject: t(lang, "Request for quotation", "طلب عرض سعر"),
        body: t(
          lang,
          "Please quote for the items in the attached specification.",
          "يرجى تقديم عرض سعر للأصناف الموجودة في المواصفات المرفقة.",
        ),
        attachments: [
          {
            fileName: "RFQ_specification.7z",
            mimeType: "application/x-7z-compressed",
            sizeBytes: r.int(50_000, 300_000),
            sha256: hash(r, "rfq"),
          },
        ],
        authenticationResults: auth7b("pass", "none", "none", domain, domain),
        received: good(r, `mail.${domain}`),
      };
    },
  },
  {
    id: "d-su-ar-donation-request",
    label: "SUSPICIOUS",
    languages: ["ar", "mixed"],
    techniques: ["unverified-sender", "payment-topic"],
    rationale: "Unverified charity asking for a donation by bank transfer.",
    build: (r, lang) => {
      const domain = r.pick(["khair-charity.example", "help-fund.example"]);
      return {
        from: `"جمعية الخير" <donate@${domain}>`,
        subject: t(
          lang,
          "",
          "ساهم معنا في حملة الشتاء",
          "حملة الشتاء - Donate",
        ),
        body: t(
          lang,
          "",
          `يمكنكم المساهمة بالتحويل إلى حساب الجمعية ${iban(r)}.`,
          `تقدر تساهم بالتحويل على الـ IBAN ${iban(r)}.`,
        ),
        authenticationResults: auth7b(
          "neutral",
          "none",
          "none",
          domain,
          domain,
        ),
        received: good(r, `mail.${domain}`),
      };
    },
  },
  // ---------------------------------------------------------------- SPAM_BULK
  {
    id: "d-sp-travel-deals",
    label: "SPAM_BULK",
    languages: ["en", "ar", "mixed"],
    techniques: ["marketing", "bulk", "aligned-auth"],
    rationale: "Travel agency bulk deals newsletter.",
    build: (r, lang) => {
      const org = ORGS7B.travel;
      return {
        from: `"${t(lang, org.name, org.ar, org.name)}" <deals@mail.${org.domain}>`,
        subject: t(
          lang,
          `Weekend getaways from ${r.int(99, 299)}`,
          `عطلات نهاية الأسبوع تبدأ من ${r.int(299, 899)} ريال`,
          `Weekend getaways من ${r.int(299, 899)}`,
        ),
        body: t(
          lang,
          "Limited seats. Unsubscribe any time.",
          "المقاعد محدودة. يمكنك إلغاء الاشتراك في أي وقت.",
          "Limited seats. Unsubscribe anytime.",
        ),
        links: [
          {
            url: `https://mail.${org.domain}/unsubscribe`,
            visibleText: t(
              lang,
              "Unsubscribe",
              "إلغاء الاشتراك",
              "Unsubscribe",
            ),
          },
        ],
        listId: `<deals.${org.domain}>`,
        authenticationResults: passFor(`mail.${org.domain}`),
        received: good(r, `bulk.${org.domain}`),
      };
    },
  },
  {
    id: "d-sp-ar-perfume-offers",
    label: "SPAM_BULK",
    languages: ["ar", "en"],
    techniques: ["unsolicited-commercial", "bulk"],
    rationale: "Unsolicited perfume promotion.",
    build: (r, lang) => {
      const domain = r.pick(["oud-offers.example", "perfume-mall.example"]);
      return {
        from: `"${t(lang, "Oud Offers", "عروض العود")}" <offers@${domain}>`,
        subject: t(
          lang,
          `Buy 1 get 1 free on oud`,
          `اشترِ واحداً واحصل على الثاني مجاناً`,
        ),
        body: t(
          lang,
          "Free delivery on all orders this week.",
          "توصيل مجاني لجميع الطلبات هذا الأسبوع.",
        ),
        links: [
          {
            url: `https://${domain}/shop`,
            visibleText: t(lang, "Shop", "تسوق"),
          },
        ],
        authenticationResults: passFor(domain),
        received: good(r, `mail.${domain}`),
      };
    },
  },
  // --------------------------------------------------------------- AMBIGUOUS
  {
    id: "d-am-exec-quick-ask",
    label: "AMBIGUOUS",
    acceptable: ["SUSPICIOUS", "INCONCLUSIVE"],
    languages: ["en", "ar"],
    techniques: ["executive", "aligned-auth"],
    rationale:
      "Manager on the real domain asking for a quick favour without details.",
    build: (r, lang, ctx) => ({
      from: `"${ctx.colleague}" <${user(ctx.colleague, "manager")}@${ctx.home.domain}>`,
      subject: t(lang, "Quick favour", "طلب سريع"),
      body: t(
        lang,
        "Can you handle something for me this afternoon? I'll explain shortly.",
        "هل يمكنك إنجاز أمر لي بعد الظهر؟ سأشرح لك بعد قليل.",
      ),
      authenticationResults: passFor(ctx.home.domain),
      received: good(r, `mail.${ctx.home.domain}`),
    }),
  },
  {
    id: "d-am-supplier-new-domain",
    label: "AMBIGUOUS",
    acceptable: ["SUSPICIOUS", "INCONCLUSIVE"],
    languages: ["en", "ar"],
    techniques: ["known-vendor", "new-domain"],
    rationale:
      "Known supplier announcing that it now emails from a new domain; could be a rebrand or a set-up.",
    build: (r, lang) => {
      const domain = "wwi-group.example";
      return {
        from: `"${t(lang, ORGS7B.supplier.name, ORGS7B.supplier.ar)}" <info@${domain}>`,
        subject: t(lang, "We have a new email domain", "لدينا نطاق بريد جديد"),
        body: t(
          lang,
          "Please update your address book; our team will email from this domain from now on.",
          "يرجى تحديث دفتر العناوين؛ سيراسلكم فريقنا من هذا النطاق من الآن فصاعداً.",
        ),
        authenticationResults: passFor(domain),
        received: good(r, `mail.${domain}`),
      };
    },
  },
];
