/*
 * Phase 7 load test for the STAGING deployment only (k6). Not run yet:
 * staging does not exist until it is approved and set up.
 *
 *   k6 run -e BASE_URL=https://<staging-host> -e SESSION=<test-account session cookie> \
 *          -e EMAIL_ID=<a test email id> tests/load/k6-staging.js
 *
 * Safety: read-only requests only. It never starts a Deep Check (no paid
 * model calls), never posts to Gmail-changing routes, and must only be
 * pointed at staging with the dedicated test account, never production.
 */
import http from "k6/http";
import { check, sleep } from "k6";

const BASE_URL = __ENV.BASE_URL;
const SESSION = __ENV.SESSION;
const EMAIL_ID = __ENV.EMAIL_ID;
if (!BASE_URL || !SESSION || !EMAIL_ID)
  throw new Error("BASE_URL, SESSION, and EMAIL_ID are required");
if (/vercel\.app$|mailshield/i.test(BASE_URL) && !/staging/i.test(BASE_URL))
  throw new Error("Refusing to run against a non-staging host");

export const options = {
  scenarios: {
    browsing: {
      executor: "ramping-vus",
      stages: [
        { duration: "1m", target: 10 },
        { duration: "3m", target: 25 },
        { duration: "1m", target: 0 },
      ],
    },
  },
  thresholds: {
    http_req_failed: ["rate<0.01"],
    "http_req_duration{page:list}": ["p(95)<1500"],
    "http_req_duration{page:email}": ["p(95)<2000"],
    "http_req_duration{api:risk}": ["p(95)<1000"],
  },
};

const params = (tag) => ({
  headers: { cookie: `__Secure-authjs.session-token=${SESSION}` },
  tags: tag,
  redirects: 0,
});

export default function () {
  check(http.get(`${BASE_URL}/`, params({ page: "list" })), {
    "list 200": (r) => r.status === 200,
  });
  check(http.get(`${BASE_URL}/emails/${EMAIL_ID}`, params({ page: "email" })), {
    "email 200": (r) => r.status === 200,
  });
  check(http.get(`${BASE_URL}/api/risk/${EMAIL_ID}`, params({ api: "risk" })), {
    "risk 200": (r) => r.status === 200,
  });
  sleep(1);
}
