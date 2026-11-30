import "server-only";
import { after } from "next/server";
import { runBasicBatch } from "../basic/service";
import { runBasic } from "../tier-context";

/**
 * Automatic analysis after an import or upload: Basic Analysis only
 * (metadata, deterministic, no AI). It never escalates to a Deep Check.
 */
export function scheduleBasicAnalysis(userId: string, emailIds?: string[]) {
  after(async () => {
    try {
      await runBasic(() => runBasicBatch(userId, emailIds));
    } catch {
      console.error("Automatic Basic Analysis failed");
    }
  });
}
