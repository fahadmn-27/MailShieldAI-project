/*
 * MailShield Phase 6.5 proof of concept, part 1 (Apps Script).
 * TEST ACCOUNT AND SYNTHETIC EMAILS ONLY. Not part of MailShield.
 *
 * Scopes (appsscript.json): gmail.addons.execute,
 * gmail.addons.current.message.action, script.external_request. No broad
 * Gmail scope. The Gmail advanced service is listed only so that the Gmail
 * REST API is enabled in the script's default Cloud project; it is not called.
 *
 * Records ONLY: HTTP statuses, Google's error reasons, presence flags,
 * counts, sizes, and SHA-256 hashes. Never subjects, addresses, bodies,
 * names, message IDs, or tokens.
 *
 * Cases: C0 granted scopes, P1 event object, P2 metadata, P3 full, P4 raw
 * (REST), P5 raw (GmailApp), P6 attachments, P-OTHER access to a different
 * message, P8 access on open before any click (opt-in), P9 token lifetime.
 */

var GMAIL = "https://gmail.googleapis.com/gmail/v1/users/me/messages/";

/* ---------- Cards ---------- */

function onHomepage() {
  return card_(
    "MailShield POC",
    "Open a synthetic test email, then use the buttons in this panel. Nothing is read until you click a button.",
    [],
  );
}

/** Contextual trigger: by default makes NO Gmail call (consent first). */
function onGmailMessageOpen(e) {
  var probe = getProp_("probeOnOpen") === "1";
  var lines = [
    "Nothing from this email has been read.",
    "Probe on open (P8): " + (probe ? "ON" : "off"),
  ];
  if (probe) {
    var result = {
      case: "P8",
      at: new Date().toISOString(),
      gmailApp: tryGmailApp_(e, false),
      rest: restGet_(e, "metadata", e.gmail && e.gmail.messageId),
    };
    log_(result);
    lines.push("P8 result: " + JSON.stringify(result));
  }
  return card_("MailShield POC", lines.join("\n"), [
    button_("Consent: run P1-P6 on this message", "runTests"),
    button_("Run P-OTHER (needs a previous run)", "runOther"),
    button_("Run P9: retry stored token", "retryStoredToken"),
    button_(probe ? "Turn P8 probe off" : "Turn P8 probe on", "toggleProbe"),
  ]);
}

/* ---------- Actions ---------- */

/** P1-P6 after the user's explicit click on this message. */
function runTests(e) {
  var started = Date.now();
  var id = e.gmail && e.gmail.messageId;
  var result = {
    case: "P1-P6",
    at: new Date().toISOString(),
    C0_scopes: grantedScopes_(),
    P1_event: {
      messageId: Boolean(id),
      threadId: Boolean(e.gmail && e.gmail.threadId),
      accessToken: Boolean(e.gmail && e.gmail.accessToken),
      bodyInEvent: Boolean(e.gmail && (e.gmail.body || e.gmail.subject)),
    },
    P2_metadata: summarize_(restGet_(e, "metadata", id)),
    P3_full: summarize_(restGet_(e, "full", id)),
    P4_raw_rest: summarize_(restGet_(e, "raw", id)),
    P5_raw_gmailapp: tryGmailApp_(e, true),
  };
  result.P6_attachment_rest = attachmentRest_(e, id);
  result.elapsedMs = Date.now() - started;
  // For P-OTHER and P9: keep this message's ID and token briefly
  // (TEST ACCOUNT ONLY; MailShield itself never stores either).
  setProp_("prevId", id || "");
  setProp_("storedToken", (e.gmail && e.gmail.accessToken) || "");
  setProp_("storedAt", String(Date.now()));
  log_(result);
  return show_("P1-P6 results", result);
}

/** P-OTHER: the current message's token must not open the previous message. */
function runOther(e) {
  var prev = getProp_("prevId");
  var current = e.gmail && e.gmail.messageId;
  var result = { case: "P-OTHER", at: new Date().toISOString() };
  if (!prev || prev === current) {
    result.skipped =
      "Run P1-P6 on a DIFFERENT message first, then open this one.";
  } else {
    result.restOtherMessage = summarize_(restGet_(e, "metadata", prev));
    result.restOtherRaw = summarize_(restGet_(e, "raw", prev));
    result.restList = summarize_(
      fetch_(GMAIL + "?maxResults=1", e.gmail.accessToken),
    );
    try {
      GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
      var other = GmailApp.getMessageById(prev);
      result.gmailAppOtherMessage = {
        ok: true,
        readable: Boolean(other && other.getId()),
      };
    } catch (err) {
      result.gmailAppOtherMessage = { ok: false, error: errorKind_(err) };
    }
    try {
      result.gmailAppSearch = {
        ok: true,
        threads: GmailApp.search("in:anywhere", 0, 1).length,
      };
    } catch (err) {
      result.gmailAppSearch = { ok: false, error: errorKind_(err) };
    }
  }
  log_(result);
  return show_("P-OTHER results", result);
}

/** P9: is a stored message token still usable later? */
function retryStoredToken() {
  var token = getProp_("storedToken");
  var id = getProp_("prevId");
  var at = Number(getProp_("storedAt") || 0);
  var result = { case: "P9", at: new Date().toISOString() };
  if (!token || !id) result.skipped = "Run P1-P6 first.";
  else {
    result.ageMinutes = Math.round((Date.now() - at) / 60000);
    result.restMetadata = summarize_(
      fetch_(GMAIL + id + "?format=metadata", token),
    );
    result.restRaw = summarize_(fetch_(GMAIL + id + "?format=raw", token));
  }
  log_(result);
  return show_("P9 results", result);
}

function toggleProbe() {
  setProp_("probeOnOpen", getProp_("probeOnOpen") === "1" ? "0" : "1");
  return CardService.newActionResponseBuilder()
    .setNotification(
      CardService.newNotification().setText(
        "P8 probe is now " +
          (getProp_("probeOnOpen") === "1" ? "ON" : "off") +
          ". Re-open the email.",
      ),
    )
    .build();
}

/* ---------- Gmail access (records only flags, sizes, hashes) ---------- */

function restGet_(e, format, id) {
  if (!id || !e.gmail || !e.gmail.accessToken)
    return { ok: false, error: "NO_EVENT_TOKEN" };
  return fetch_(GMAIL + id + "?format=" + format, e.gmail.accessToken);
}

function fetch_(url, messageToken) {
  var response = UrlFetchApp.fetch(url, {
    method: "get",
    muteHttpExceptions: true,
    headers: {
      Authorization: "Bearer " + ScriptApp.getOAuthToken(),
      "X-Goog-Gmail-Access-Token": messageToken,
    },
  });
  var status = response.getResponseCode();
  var body = null;
  try {
    body = JSON.parse(response.getContentText());
  } catch (err) {
    body = null;
  }
  return { status: status, body: body };
}

/** Converts a Gmail API response into content-free facts. */
function summarize_(response) {
  if (!response || response.ok === false) return response;
  var b = response.body || {};
  if (response.status !== 200) {
    var err = (b.error && b.error.errors && b.error.errors[0]) || {};
    return {
      status: response.status,
      reason: err.reason || (b.error && b.error.status) || null,
      message:
        b.error && b.error.message
          ? String(b.error.message).slice(0, 160)
          : null,
    };
  }
  var out = { status: 200 };
  if (Array.isArray(b.messages)) out.listCount = b.messages.length;
  if (b.payload) {
    var headers = b.payload.headers || [];
    out.headerCount = headers.length;
    out.headerFlags = headerFlags_(
      headers.map(function (h) {
        return h.name;
      }),
    );
    var parts = flatten_(b.payload);
    out.partCount = parts.length;
    out.bodyBytesInline = parts.reduce(function (t, p) {
      return t + ((p.body && p.body.size) || 0);
    }, 0);
    out.attachmentParts = parts.filter(function (p) {
      return p.body && p.body.attachmentId;
    }).length;
  }
  if (b.raw) {
    var bytes = Utilities.base64DecodeWebSafe(b.raw);
    var text = Utilities.newBlob(bytes).getDataAsString();
    var names =
      text.split(/\r?\n\r?\n/)[0].match(/^[A-Za-z0-9-]+(?=:)/gm) || [];
    out.rawBytes = bytes.length;
    out.rawSha256 = sha256Hex_(bytes);
    out.rawHeaderFlags = headerFlags_(names);
    out.rawReceivedCount = names.filter(function (n) {
      return /^received$/i.test(n);
    }).length;
    out.rawHasMimeParts = /Content-Type:\s*multipart\//i.test(text);
  }
  return out;
}

function attachmentRest_(e, id) {
  var full = restGet_(e, "full", id);
  if (!full || full.status !== 200)
    return { skipped: "full format unavailable" };
  var parts = flatten_(full.body.payload).filter(function (p) {
    return p.body && p.body.attachmentId;
  });
  if (!parts.length) return { skipped: "no attachment parts" };
  return parts.slice(0, 3).map(function (p) {
    var r = fetch_(
      GMAIL + id + "/attachments/" + p.body.attachmentId,
      e.gmail.accessToken,
    );
    if (r.status !== 200) return summarize_(r);
    var bytes = Utilities.base64DecodeWebSafe(r.body.data);
    return { status: 200, bytes: bytes.length, sha256: sha256Hex_(bytes) };
  });
}

/** P5 (and P8 without a click): the Apps Script Gmail service. */
function tryGmailApp_(e, full) {
  var out = {};
  try {
    GmailApp.setCurrentMessageAccessToken(e.gmail.accessToken);
    var m = GmailApp.getMessageById(e.gmail.messageId);
    out.getFrom = safe_(function () {
      return Boolean(m.getFrom());
    });
    out.getSubject = safe_(function () {
      return Boolean(m.getSubject());
    });
    out.authResultsHeader = safe_(function () {
      return Boolean(m.getHeader("Authentication-Results"));
    });
    out.dkimSignatureHeader = safe_(function () {
      return Boolean(m.getHeader("DKIM-Signature"));
    });
    if (full) {
      out.plainBodyChars = safe_(function () {
        return m.getPlainBody().length;
      });
      out.htmlBodyChars = safe_(function () {
        return m.getBody().length;
      });
      out.raw = safe_(function () {
        var raw = m.getRawContent();
        var bytes = Utilities.newBlob(raw).getBytes();
        return { bytes: bytes.length, sha256: sha256Hex_(bytes) };
      });
      out.attachments = safe_(function () {
        return m
          .getAttachments({ includeInlineImages: true })
          .map(function (a) {
            var bytes = a.getBytes();
            return { bytes: bytes.length, sha256: sha256Hex_(bytes) };
          });
      });
    }
  } catch (err) {
    out.error = errorKind_(err);
  }
  return out;
}

/* ---------- Helpers ---------- */

function grantedScopes_() {
  var r = UrlFetchApp.fetch(
    "https://oauth2.googleapis.com/tokeninfo?access_token=" +
      encodeURIComponent(ScriptApp.getOAuthToken()),
    { muteHttpExceptions: true },
  );
  try {
    return (JSON.parse(r.getContentText()).scope || "").split(" ").sort();
  } catch (err) {
    return "UNKNOWN";
  }
}

function headerFlags_(names) {
  var lower = names.map(function (n) {
    return String(n).toLowerCase();
  });
  var want = [
    "authentication-results",
    "dkim-signature",
    "received",
    "received-spf",
    "arc-authentication-results",
    "return-path",
    "message-id",
    "from",
    "to",
    "subject",
    "date",
  ];
  var flags = {};
  want.forEach(function (w) {
    flags[w] = lower.indexOf(w) >= 0;
  });
  return flags;
}

function flatten_(part) {
  var out = [part];
  (part.parts || []).forEach(function (p) {
    out = out.concat(flatten_(p));
  });
  return out;
}

function sha256Hex_(bytes) {
  return Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, bytes)
    .map(function (b) {
      return ("0" + (b & 0xff).toString(16)).slice(-2);
    })
    .join("");
}

function safe_(fn) {
  try {
    return fn();
  } catch (err) {
    return { error: errorKind_(err) };
  }
}

/** Error class and Google's message, truncated; never data. */
function errorKind_(err) {
  return String((err && err.message) || err).slice(0, 160);
}

function getProp_(key) {
  try {
    return PropertiesService.getUserProperties().getProperty(key);
  } catch (err) {
    return null;
  }
}

function setProp_(key, value) {
  try {
    PropertiesService.getUserProperties().setProperty(key, value);
  } catch (err) {
    /* storage unavailable: P-OTHER and P9 will report "skipped" */
  }
}

function log_(result) {
  console.log(JSON.stringify(result));
}

function show_(title, result) {
  return CardService.newActionResponseBuilder()
    .setNavigation(
      CardService.newNavigation().pushCard(
        card_(
          title,
          "Copy this JSON into the results file:\n" +
            JSON.stringify(result, null, 1),
          [],
        ),
      ),
    )
    .build();
}

function card_(title, text, buttons) {
  var section = CardService.newCardSection().addWidget(
    CardService.newTextParagraph().setText(text.replace(/</g, "&lt;")),
  );
  buttons.forEach(function (b) {
    section.addWidget(b);
  });
  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle(title))
    .addSection(section)
    .build();
}

function button_(label, fn) {
  return CardService.newTextButton()
    .setText(label)
    .setOnClickAction(CardService.newAction().setFunctionName(fn));
}
