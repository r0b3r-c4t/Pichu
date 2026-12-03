import assert from 'node:assert/strict';
import { execFile, type ExecFileException } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { promisify } from 'node:util';

const run = promisify(execFile);
const docker = (...args: string[]) =>
  run('docker', args, { timeout: 60_000, maxBuffer: 4_194_304 });

export const AUTOMATION_TEST_DATABASE = 'automation_test_db';

export interface AutomationMongo {
  uri: string;
  password: string;
  binding: string;
  cleanup(): Promise<void>;
}

/** mongosh treats a free-standing `-…` password as an option; always pass `--password=value`. */
export function mongoshPasswordArg(password: string): string {
  return `--password=${password}`;
}

/** Strips credential-bearing fragments from helper errors so retries never leak passwords. */
export function sanitizeAutomationMongoError(error: unknown): Error {
  const asError =
    error instanceof Error ? error : new Error(typeof error === 'string' ? error : 'Unknown error');
  const scrub = (value: string) =>
    value
      .replace(/--password=\S+/gi, '--password=<redacted>')
      .replace(/\b(password|pwd|MONGO_INITDB_ROOT_PASSWORD)[=:\s]+\S+/gi, '$1=<redacted>')
      .replace(/mongodb(?:\+srv)?:\/\/[^/\s]+/gi, 'mongodb://<redacted>');
  const sanitized = new Error(scrub(asError.message));
  sanitized.name = asError.name;
  if (typeof (asError as ExecFileException).stderr === 'string') {
    (sanitized as ExecFileException).stderr = scrub(
      (asError as ExecFileException).stderr as string,
    );
  }
  if (typeof (asError as ExecFileException).stdout === 'string') {
    (sanitized as ExecFileException).stdout = scrub(
      (asError as ExecFileException).stdout as string,
    );
  }
  return sanitized;
}

async function retry<T>(label: string, attempt: () => Promise<T>): Promise<T> {
  for (let index = 0; ; index += 1) {
    try {
      return await attempt();
    } catch (error) {
      if (index >= 119) {
        const safe = sanitizeAutomationMongoError(error);
        throw new Error(`${label} did not become ready: ${safe.message}`, { cause: error });
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
  }
}

/**
 * Disposable, authenticated MongoDB 8 owned by the Automation test suite (D7: shared helpers stay
 * untouched). Data lives on tmpfs, the port binds to 127.0.0.1 only, and the application user has
 * readWrite on the isolated `automation_test_db` and nothing else.
 */
export async function startAutomationMongo(options: {
  replicaSet: boolean;
  /** Optional password override so tests can force values that begin with `-`. */
  password?: string;
  rootPassword?: string;
}): Promise<AutomationMongo> {
  await docker('info', '--format', '{{.ServerVersion}}');
  const id = randomUUID().replaceAll('-', '');
  const container = `pichu-tkt018-${options.replicaSet ? 'rs' : 'standalone'}-${id}`;
  const rootUser = `root_${id.slice(0, 8)}`;
  const rootPassword = options.rootPassword ?? randomBytes(24).toString('base64url');
  const user = `automation_${id.slice(0, 8)}`;
  const password = options.password ?? randomBytes(24).toString('base64url');
  const createUser = `db.getSiblingDB("${AUTOMATION_TEST_DATABASE}").createUser({user:"${user}",pwd:"${password}",roles:[{role:"readWrite",db:"${AUTOMATION_TEST_DATABASE}"}]})`;
  const common = [
    'run',
    '--detach',
    '--name',
    container,
    '--label',
    `pichu.tkt018=${id}`,
    '--publish',
    '127.0.0.1::27017',
    '--tmpfs',
    '/data/db',
    '--tmpfs',
    '/data/configdb',
  ];
  let created = false;
  try {
    if (options.replicaSet) {
      const init = `set -eu
key=/tmp/mongo-keyfile
head -c 756 /dev/urandom | base64 | tr -d '\\n' > "$key"
chmod 400 "$key"
mongod --replSet pichu_test --bind_ip_all --auth --keyFile "$key" --dbpath /data/db --fork --logpath /tmp/mongod.log >/dev/null
for i in $(seq 1 60); do mongosh --quiet --eval 'db.hello().ok' >/dev/null 2>&1 && break; sleep 1; done
mongosh --quiet --eval 'rs.initiate({_id:"pichu_test",members:[{_id:0,host:"localhost:27017"}]})' >/dev/null
for i in $(seq 1 60); do mongosh --quiet --eval 'if (!db.hello().isWritablePrimary) quit(1)' >/dev/null 2>&1 && break; sleep 1; done
mongosh --quiet --eval 'db.getSiblingDB("admin").createUser({user:"${rootUser}",pwd:"${rootPassword}",roles:[{role:"root",db:"admin"}]})' >/dev/null
mongosh --quiet --username "${rootUser}" ${mongoshPasswordArg(rootPassword)} --authenticationDatabase admin --eval '${createUser}' >/dev/null
echo PICHU_AUTOMATION_READY
tail -f /dev/null`;
      await docker(...common, 'mongo:8.0.17', 'bash', '-ec', init);
      created = true;
      await retry('MongoDB replica set initialization', async () => {
        const { stdout } = await docker('logs', container);
        assert.match(stdout, /PICHU_AUTOMATION_READY/);
      });
    } else {
      await docker(
        ...common,
        '--env',
        `MONGO_INITDB_ROOT_USERNAME=${rootUser}`,
        '--env',
        `MONGO_INITDB_ROOT_PASSWORD=${rootPassword}`,
        'mongo:8.0.17',
      );
      created = true;
      await retry('MongoDB standalone initialization', async () => {
        const { stdout, stderr } = await docker('logs', container);
        assert.match(`${stdout}${stderr}`, /MongoDB init process complete; ready for start up/);
      });
      const admin = [
        'exec',
        container,
        'mongosh',
        '--quiet',
        '--username',
        rootUser,
        mongoshPasswordArg(rootPassword),
        '--authenticationDatabase',
        'admin',
        '--eval',
      ];
      await retry('MongoDB standalone authentication', () => docker(...admin, 'db.hello()'));
      await docker(...admin, createUser);
    }
    const binding = await retry('MongoDB port binding', async () => {
      const value = (await docker('port', container, '27017/tcp')).stdout.trim();
      assert.match(value, /^127\.0\.0\.1:[0-9]+$/);
      return value;
    });
    const topology = options.replicaSet ? 'replicaSet=pichu_test&' : '';
    const uri = `mongodb://${user}:${encodeURIComponent(password)}@${binding}/${AUTOMATION_TEST_DATABASE}?authSource=${AUTOMATION_TEST_DATABASE}&${topology}directConnection=true`;
    await retry('MongoDB automation user', () =>
      docker(
        'exec',
        container,
        'mongosh',
        '--quiet',
        '--username',
        user,
        mongoshPasswordArg(password),
        '--authenticationDatabase',
        AUTOMATION_TEST_DATABASE,
        '--eval',
        'db.runCommand({ping:1})',
      ),
    );
    return {
      uri,
      password,
      binding,
      async cleanup() {
        await docker('rm', '--force', container).catch(() => undefined);
      },
    };
  } catch (error) {
    if (created) await docker('rm', '--force', container).catch(() => undefined);
    throw sanitizeAutomationMongoError(error);
  }
}
