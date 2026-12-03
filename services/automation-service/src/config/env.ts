import { z } from 'zod';
import {
  internalCallerNameSchema,
  internalEnvironmentSchema,
  internalKeyIdSchema,
} from '@pichu/contracts';
import { decodeBytes32, validateKeyring, type Keyring } from '@pichu/internal-auth';

export const AUTOMATION_DATABASE_NAME = 'automation_db';

const FORBIDDEN_DATABASE_NAMES = new Set([
  'admin',
  'local',
  'config',
  'identity_db',
  'identity_test_db',
  'vehicle_db',
  'vehicle_test_db',
  'device_db',
  'device_test_db',
]);

/** Test runs never share the operational database name, so a test cannot touch real data. */
const ALLOWED_TEST_DATABASE_PATTERN = /^automation_test(?:_[a-z0-9]{1,48})?_db$/;

function parseMongoDatabaseUrl(value: string): URL | undefined {
  if (!value.startsWith('mongodb://') && !value.startsWith('mongodb+srv://')) return undefined;
  try {
    const parsed = new URL(value);
    return parsed.hostname ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function databaseNameOf(url: URL): string | undefined {
  try {
    return decodeURIComponent(url.pathname.replace(/^\/+/, ''));
  } catch {
    return undefined;
  }
}

const serviceUrlSchema = z
  .string()
  .trim()
  .refine(
    (value) => {
      try {
        const url = new URL(value);
        return ['http:', 'https:'].includes(url.protocol) && url.hostname.length > 0;
      } catch {
        return false;
      }
    },
    { message: 'Service URL must be a valid HTTP or HTTPS URL' },
  );

const envSchema = z
  .object({
    HOST: z.string().trim().min(1).default('0.0.0.0'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3004),
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    DATABASE_URL: z.string().trim().min(1),
    VEHICLE_SERVICE_URL: serviceUrlSchema.default('http://127.0.0.1:3002'),
    DEVICE_SERVICE_URL: serviceUrlSchema.default('http://127.0.0.1:3003'),
    INTERNAL_AUTH_ENVIRONMENT: internalEnvironmentSchema.default('development'),
    INTERNAL_AUTH_KEYRING_JSON: z.string().trim().min(2),
    INTERNAL_AUTH_BODY_LIMIT: z.coerce.number().int().min(1).max(1_048_576).default(1_048_576),
    AUTOMATION_INTERNAL_TLS_CA_PATH: z.string().trim().min(1).optional(),
    TLS_CERT_PATH: z.string().trim().min(1).optional(),
    TLS_KEY_PATH: z.string().trim().min(1).optional(),
    TLS_CA_PATH: z.string().trim().min(1).optional(),
  })
  .superRefine((env, context) => {
    const issue = (message: string) =>
      context.addIssue({ code: 'custom', path: ['DATABASE_URL'], message });
    const mongoUrl = parseMongoDatabaseUrl(env.DATABASE_URL);
    if (!mongoUrl) {
      issue('DATABASE_URL must be a valid mongodb:// or mongodb+srv:// URI');
      return;
    }
    const dbName = databaseNameOf(mongoUrl);
    if (dbName === undefined || dbName.length === 0) {
      issue('DATABASE_URL must name the Automation database explicitly');
      return;
    }
    const explicitDbName = mongoUrl.searchParams.get('dbName');
    if (explicitDbName !== null && explicitDbName !== dbName) {
      issue('DATABASE_URL must not specify a conflicting dbName query parameter');
    }
    if (FORBIDDEN_DATABASE_NAMES.has(dbName)) {
      issue('DATABASE_URL cannot target another service or administrative database');
      return;
    }
    if (env.NODE_ENV === 'test') {
      if (!ALLOWED_TEST_DATABASE_PATTERN.test(dbName)) {
        issue(
          'Test DATABASE_URL must target automation_test_db or an isolated automation_test_*_db',
        );
      }
    } else if (dbName !== AUTOMATION_DATABASE_NAME) {
      issue('DATABASE_URL must target automation_db outside explicit test mode');
    }
    if (env.NODE_ENV === 'production' && (!mongoUrl.username || !mongoUrl.password)) {
      issue('Production DATABASE_URL must include explicit authentication credentials');
    }
    if (env.NODE_ENV === 'production') {
      if (env.INTERNAL_AUTH_ENVIRONMENT !== 'production') {
        context.addIssue({
          code: 'custom',
          path: ['INTERNAL_AUTH_ENVIRONMENT'],
          message: 'INTERNAL_AUTH_ENVIRONMENT must be production when NODE_ENV is production',
        });
      }
      for (const field of ['VEHICLE_SERVICE_URL', 'DEVICE_SERVICE_URL'] as const) {
        if (!env[field].startsWith('https://')) {
          context.addIssue({
            code: 'custom',
            path: [field],
            message: `${field} must use HTTPS in production`,
          });
        }
      }
      if (!env.AUTOMATION_INTERNAL_TLS_CA_PATH) {
        context.addIssue({
          code: 'custom',
          path: ['AUTOMATION_INTERNAL_TLS_CA_PATH'],
          message: 'AUTOMATION_INTERNAL_TLS_CA_PATH is required in production',
        });
      }
    }
  });

export type AutomationEnv = z.infer<typeof envSchema>;

export function loadEnv(source: NodeJS.ProcessEnv = process.env): AutomationEnv {
  return envSchema.parse(source);
}

/** Describes configuration issues by field and rule only; configured values are never echoed. */
export function describeEnvIssues(error: z.ZodError): string[] {
  return error.issues.map((item) => `${item.path.join('.') || '(root)'}: ${item.message}`);
}

const keyringEntrySchema = z.strictObject({
  environment: internalEnvironmentSchema,
  sender: internalCallerNameSchema,
  audience: internalCallerNameSchema,
  keyId: internalKeyIdSchema,
  secretBase64Url: z.string(),
  notBefore: z.number().int().nonnegative().safe(),
  notAfter: z.number().int().nonnegative().safe(),
  state: z.enum(['active', 'previous', 'revoked']),
});

export function parseInternalKeyring(env: AutomationEnv): Keyring {
  try {
    const parsed = z.array(keyringEntrySchema).parse(JSON.parse(env.INTERNAL_AUTH_KEYRING_JSON));
    if (parsed.some((entry) => entry.environment !== env.INTERNAL_AUTH_ENVIRONMENT))
      throw new Error();
    const keyring: Keyring = parsed.map((entry) => ({
      ...entry,
      secret: decodeBytes32(entry.secretBase64Url),
    }));
    validateKeyring(keyring);
    return keyring;
  } catch {
    throw new Error('Invalid internal authentication configuration');
  }
}
