import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

export default defineConfig([
  ...nextVitals,
  ...nextTs,
  // Phase 6.1: automatic (metadata-only) code must not import content,
  // full-message Gmail access, or AI-provider modules. tests/tier-boundary.test.ts
  // checks the full import graph; this rule flags direct imports in editors.
  {
    files: [
      "lib/basic/**/*.ts",
      "lib/gmail/sync.ts",
      "lib/gmail/sync-core.ts",
      "lib/gmail/monitor.ts",
      "lib/gmail/monitor-core.ts",
      "lib/gmail/labels.ts",
      "lib/gmail/metadata-*.ts",
      "lib/analysis/automatic.ts",
      "app/api/gmail/pubsub/**/*.ts",
      "app/api/gmail/maintenance/**/*.ts",
      "app/api/analysis/batch/**/*.ts",
    ],
    rules: {
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: [
                "**/gmail/content-client",
                "**/gmail/parser",
                "**/raw-message",
                "**/email-content",
                "**/analysis/analyze",
                "**/analysis/provider",
                "**/deep-check/*",
                "**/playbook/agent/*",
              ],
              message:
                "Automatic analysis is metadata-only: content and AI modules are Deep Check only.",
            },
            {
              group: ["**/tier-context"],
              importNames: ["enterDeepCheckUnchecked"],
              message:
                "Only lib/deep-check/authorization.ts may enter a Deep Check.",
            },
          ],
        },
      ],
    },
  },
  globalIgnores([
    ".next/**",
    "out/**",
    "build/**",
    "lib/generated/**",
    "next-env.d.ts",
    "tests/node-user-shim.cjs",
  ]),
]);
