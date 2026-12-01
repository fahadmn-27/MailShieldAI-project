/*
 * CI dependency gate (Phase 7): fails on any high or critical advisory in
 * production dependencies, except reviewed exceptions that are not
 * reachable at runtime. Every exception names its package, the reason,
 * and an expiry date after which it must be reviewed again.
 *
 *   node scripts/audit-gate.mjs
 */
import { execFileSync } from "node:child_process";

const EXCEPTIONS = [
  {
    package: "nodemailer",
    via: ["next-auth", "@auth/core", "@auth/prisma-adapter"],
    reason:
      "Transitive dependency of next-auth's email provider. MailShield configures no email sign-in provider, so nodemailer is never loaded; no fixed next-auth release exists yet.",
    expires: "2027-02-28",
  },
  {
    package: "effect",
    via: ["prisma", "@prisma/config"],
    reason:
      "ReDoS in Effect Schema.TemplateLiteral, used by Prisma's config and CLI tooling on the repository's own schema only; never on user input. No fixed Prisma 7 release yet.",
    expires: "2027-02-28",
  },
];

let output;
try {
  output = execFileSync("npm", ["audit", "--omit=dev", "--json"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
} catch (error) {
  // npm audit exits non-zero when it finds advisories; the JSON is still printed.
  output = error.stdout;
}
const report = JSON.parse(output);
const today = new Date().toISOString().slice(0, 10);
const failures = [];
const accepted = [];
for (const [name, entry] of Object.entries(report.vulnerabilities ?? {})) {
  for (const via of entry.via) {
    if (typeof via !== "object") continue; // reported on its own entry
    if (!["high", "critical"].includes(via.severity)) continue;
    const exception = EXCEPTIONS.find(
      (item) => item.package === via.name && item.expires >= today,
    );
    const line = `${via.severity} ${via.name} (${name}): ${via.title} ${via.url}`;
    if (exception) accepted.push(line);
    else failures.push(line);
  }
}
const unique = (list) => [...new Set(list)];
for (const line of unique(accepted)) console.log(`accepted: ${line}`);
if (failures.length) {
  for (const line of unique(failures)) console.error(`FAIL: ${line}`);
  console.error(
    `${unique(failures).length} unaccepted high/critical production advisories.`,
  );
  process.exit(1);
}
console.log(
  `Dependency gate passed (${unique(accepted).length} reviewed exceptions).`,
);
