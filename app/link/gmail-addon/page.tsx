import { redirect } from "next/navigation";
import Link from "next/link";
import { auth, signIn } from "@/auth";
import { googleSubFor, linkAddon, readLinkNonce } from "@/lib/addon/link";

export const dynamic = "force-dynamic";

const MESSAGES: Record<string, string> = {
  ADDON_LINK_INVALID: "This connection link is not valid.",
  ADDON_LINK_EXPIRED:
    "This connection link has expired. Open the MailShield add-on in Gmail and choose Connect again.",
  ADDON_LINK_ACCOUNT_MISMATCH:
    "You are signed in to MailShield with a different Google account from the one using the add-on. Sign out, then sign in with the same Google account.",
};

function Shell({ children }: { children: React.ReactNode }) {
  return (
    <main className="entry-shell">
      <section className="entry-card">
        <span className="brand-mark">MS</span>
        <p className="eyebrow">MAILSHIELD AI · GMAIL ADD-ON</p>
        {children}
      </section>
    </main>
  );
}

export default async function LinkGmailAddonPage({
  searchParams,
}: {
  searchParams: Promise<{ nonce?: string; done?: string }>;
}) {
  const { nonce, done } = await searchParams;
  if (done)
    return (
      <Shell>
        <h1>Gmail Add-on connected</h1>
        <p>
          Return to Gmail and reopen the MailShield add-on. Deep Check reads an
          email only when you click Send and analyze.
        </p>
        <Link className="button primary" href="/">
          Open MailShield
        </Link>
      </Shell>
    );
  const target = `/link/gmail-addon?nonce=${encodeURIComponent(nonce ?? "")}`;
  let addonAccount: { sub: string; email: string | null };
  try {
    addonAccount = readLinkNonce(nonce ?? "");
  } catch (error) {
    const code = error instanceof Error ? error.message : "";
    return (
      <Shell>
        <h1>Cannot connect</h1>
        <p>{MESSAGES[code] ?? MESSAGES.ADDON_LINK_INVALID}</p>
      </Shell>
    );
  }
  const session = await auth();
  if (!session?.user.id)
    return (
      <Shell>
        <h1>Connect the Gmail Add-on</h1>
        <p>
          Sign in to MailShield with the Google account that uses the add-on
          {addonAccount.email ? ` (${addonAccount.email})` : ""}.
        </p>
        <form
          action={async () => {
            "use server";
            await signIn("google", { redirectTo: target });
          }}
        >
          <button className="button primary" type="submit">
            Sign in with Google
          </button>
        </form>
      </Shell>
    );
  const sameAccount =
    (await googleSubFor(session.user.id)) === addonAccount.sub;
  if (!sameAccount)
    return (
      <Shell>
        <h1>Different Google account</h1>
        <p>{MESSAGES.ADDON_LINK_ACCOUNT_MISMATCH}</p>
      </Shell>
    );
  return (
    <Shell>
      <h1>Connect the Gmail Add-on?</h1>
      <p>
        This lets the MailShield add-on in Gmail
        {addonAccount.email ? ` for ${addonAccount.email}` : ""} send an email
        to your MailShield account, only when you click Send and analyze on that
        email. The add-on never reads your inbox and MailShield never changes
        your mail. You can disconnect it at any time.
      </p>
      <form
        action={async () => {
          "use server";
          const current = await auth();
          if (!current?.user.id) redirect(target);
          await linkAddon(current.user.id, nonce ?? "");
          redirect("/link/gmail-addon?done=1");
        }}
      >
        <button className="button primary" type="submit">
          Connect
        </button>
      </form>
      <Link className="text-link" href="/">
        Cancel
      </Link>
    </Shell>
  );
}
