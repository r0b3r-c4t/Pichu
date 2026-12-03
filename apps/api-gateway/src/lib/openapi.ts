import { z } from 'zod';

export interface JsonSchemaOptions {
  /**
   * Render schemas that JSON Schema cannot express (`z.custom` predicates) as an open schema.
   * The Zod schema stays the authority: handlers always re-validate with it.
   */
  unrepresentableAsAny?: boolean;
}

export function jsonSchema(
  schema: z.ZodType,
  options: JsonSchemaOptions = {},
): Record<string, unknown> {
  const generated = z.toJSONSchema(schema, {
    target: 'draft-7',
    ...(options.unrepresentableAsAny ? { unrepresentable: 'any' as const } : {}),
  }) as Record<string, unknown>;
  delete generated.$schema;
  return generated;
}
