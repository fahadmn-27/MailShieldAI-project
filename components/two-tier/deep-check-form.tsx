"use client";
import { useState } from "react";
import { Loader2, SearchCheck } from "lucide-react";

/**
 * Starts a Deep Check. The user must explicitly authorize reading this
 * email's content before the button is enabled.
 */
export function DeepCheckForm({
  emailId,
  aiEnabled,
  disabledReason,
  again,
  source = "GMAIL",
}: {
  emailId: string;
  source?: "GMAIL" | "EML_UPLOAD";
  aiEnabled: boolean;
  disabledReason: string | null;
  again: boolean;
}) {
  const [authorized, setAuthorized] = useState(false);
  const [pending, setPending] = useState(false);
  return (
    <form
      className="deep-check-form"
      action={`/api/deep-check/${emailId}`}
      method="post"
      onSubmit={() => setPending(true)}
    >
      <div className="authorization-box">
        <strong>What a Deep Check does</strong>
        <ul>
          <li>
            {source === "GMAIL"
              ? "Reads this email's body, links, and attachments from Gmail (this email only)."
              : "Analyzes the body, links, and attachments of the file you uploaded (stored encrypted)."}
          </li>
          <li>
            {aiEnabled
              ? "Sends the email's text, links, headers, and attachment names to the AI provider for analysis."
              : "AI processing is off in your settings, so no content is sent to an AI provider; the other checks still run."}
          </li>
          <li>
            Looks up hashes and URL hashes with reputation services if lookups
            are on.
          </li>
          <li>
            Stores the content encrypted and deletes it with the email after 30
            days.
          </li>
        </ul>
        <label className="toggle-row">
          <input type="checkbox" name="allowUrlSubmission" disabled={pending} />
          Also submit this email&apos;s links to urlscan.io as private scans
          (optional)
        </label>
        <label className="toggle-row authorize">
          <input
            type="checkbox"
            name="authorized"
            required
            checked={authorized}
            onChange={(event) => setAuthorized(event.target.checked)}
            disabled={pending}
          />
          I authorize MailShield to read this email&apos;s content for this Deep
          Check.
        </label>
      </div>
      {disabledReason && <p className="notice error">{disabledReason}</p>}
      <button
        className="button primary deep-check-button"
        type="submit"
        disabled={!authorized || pending || Boolean(disabledReason)}
        aria-busy={pending}
      >
        {pending ? (
          <>
            <Loader2 size={16} className="inv-spin" /> Running Deep Check… this
            can take up to a minute
          </>
        ) : (
          <>
            <SearchCheck size={16} />{" "}
            {again ? "Run Deep Check again" : "Run Deep Check"}
          </>
        )}
      </button>
    </form>
  );
}
