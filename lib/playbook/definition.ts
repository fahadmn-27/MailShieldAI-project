import { z } from "zod";
import phishingAnalysisV1 from "./phishing-analysis.v1.json";

export const notApplicableConditions = [
  "no_public_ips",
  "no_urls",
  "no_attachments",
] as const;
export type NotApplicableCondition = (typeof notApplicableConditions)[number];

const actionSchema = z.object({
  id: z.string().regex(/^[a-z][a-z0-9_]*$/),
  description: z.string().min(1),
  mandatory: z.boolean(),
  notApplicableWhen: z.enum(notApplicableConditions).optional(),
  tools: z.array(z.string().min(1)).min(1),
});

const stageSchema = z.object({
  id: z.string().regex(/^[a-z][a-z0-9_]*$/),
  ordinal: z.number().int().positive(),
  name: z.string().min(1),
  objective: z.string().min(1),
  requiredInputs: z.array(z.string().min(1)).min(1),
  requiredActions: z.array(actionSchema).min(1),
  expectedOutputs: z.array(z.string().min(1)).min(1),
  completionConditions: z.array(z.string().min(1)).min(1),
  decision: z
    .object({
      question: z.string().min(1),
      onYes: z.string().optional(),
      onNo: z.string().optional(),
    })
    .optional(),
  nextStage: z.string().nullable(),
  /**
   * Whether this stage gathers or decides security evidence. Mandatory gaps
   * in a verdict-relevant stage block a BENIGN verdict; gaps in later
   * documentation stages are reported separately.
   */
  verdictRelevant: z.boolean(),
});

export const playbookSchema = z
  .object({
    id: z.string().min(1),
    version: z.string().regex(/^\d+\.\d+\.\d+$/),
    title: z.string().min(1),
    globalRules: z.array(z.string().min(1)).min(1),
    stages: z.array(stageSchema).min(1),
  })
  .superRefine((playbook, ctx) => {
    const ids = new Set<string>();
    playbook.stages.forEach((stage, index) => {
      if (stage.ordinal !== index + 1)
        ctx.addIssue({
          code: "custom",
          message: `Stage ${stage.id} must have ordinal ${index + 1}.`,
        });
      if (ids.has(stage.id))
        ctx.addIssue({
          code: "custom",
          message: `Duplicate stage ${stage.id}.`,
        });
      ids.add(stage.id);
      const expectedNext = playbook.stages[index + 1]?.id ?? null;
      if (stage.nextStage !== expectedNext)
        ctx.addIssue({
          code: "custom",
          message: `Stage ${stage.id} must hand off to ${expectedNext ?? "nothing"}; stages run strictly in order.`,
        });
      const actionIds = new Set<string>();
      for (const action of stage.requiredActions) {
        if (actionIds.has(action.id))
          ctx.addIssue({
            code: "custom",
            message: `Duplicate action ${action.id} in ${stage.id}.`,
          });
        actionIds.add(action.id);
      }
      const verdictOrdinal = playbook.stages.find(
        (item) => item.id === "verdict",
      )?.ordinal;
      if (
        verdictOrdinal &&
        stage.ordinal <= verdictOrdinal &&
        !stage.verdictRelevant
      )
        ctx.addIssue({
          code: "custom",
          message: `Stage ${stage.id} runs before or at the verdict and must be verdict-relevant.`,
        });
      if (!stage.requiredActions.some((action) => action.mandatory))
        ctx.addIssue({
          code: "custom",
          message: `Stage ${stage.id} needs at least one mandatory action.`,
        });
    });
  });

export type PlaybookDefinition = z.infer<typeof playbookSchema>;
export type PlaybookStageDefinition = PlaybookDefinition["stages"][number];
export type PlaybookActionDefinition =
  PlaybookStageDefinition["requiredActions"][number];

/** The active playbook, validated once at module load so a broken definition fails fast. */
export const PHISHING_PLAYBOOK: PlaybookDefinition =
  playbookSchema.parse(phishingAnalysisV1);

export function stageByOrdinal(
  playbook: PlaybookDefinition,
  ordinal: number,
): PlaybookStageDefinition {
  const stage = playbook.stages[ordinal - 1];
  if (!stage || stage.ordinal !== ordinal)
    throw new Error("PLAYBOOK_STAGE_NOT_FOUND");
  return stage;
}

/** Stage ids whose mandatory gaps count against a BENIGN verdict. */
export function verdictRelevantStageIds(playbook: PlaybookDefinition) {
  return new Set(
    playbook.stages
      .filter((stage) => stage.verdictRelevant)
      .map((stage) => stage.id),
  );
}
