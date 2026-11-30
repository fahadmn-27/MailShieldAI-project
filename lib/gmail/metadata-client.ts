import "server-only";
import type { GmailConnection } from "../generated/prisma/client";
import { gmailFor } from "./client";
import { createMetadataGmail } from "./metadata-core";

/** Metadata-only Gmail access for automatic work (sync, watch, labels). */
export async function metadataGmailFor(connection: GmailConnection) {
  return createMetadataGmail(await gmailFor(connection));
}
