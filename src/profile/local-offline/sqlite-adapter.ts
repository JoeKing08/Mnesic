/**
 * Pluggable synchronous SQLite adapter for Mnesic local-offline storage.
 *
 * Desktop / server runtimes (Node 22+) default transparently to Node's built-in
 * `node:sqlite` (`DatabaseSync`) loaded lazily so importing Mnesic on older
 * embedded runtimes (such as `nodejs-mobile` v18.20.4 on Android/iOS) never
 * fails at module load time. Mobile shells register a thin native SQLite or
 * WASM driver via `registerSqliteDriver(...)` before opening any bank.
 */

import crypto from 'node:crypto';
import { createRequire } from 'node:module';

export interface SqliteRunResult {
  readonly changes: number | bigint;
  readonly lastInsertRowid?: number | bigint;
}

export interface SqliteStatementLike {
  run(...params: unknown[]): SqliteRunResult;
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
}

export interface SqliteDatabaseLike {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatementLike;
  close(): void;
}

export interface SqliteOpenOptions {
  readonly readOnly?: boolean;
}

export interface SqliteDriver {
  readonly name: string;
  open(dbPath: string, opts?: SqliteOpenOptions): SqliteDatabaseLike;
}

let customDriver: SqliteDriver | null = null;
let cachedBuiltinCtor: (new (dbPath: string, opts?: SqliteOpenOptions) => SqliteDatabaseLike) | null | undefined;

function loadBuiltinNodeSqlite(): (new (dbPath: string, opts?: SqliteOpenOptions) => SqliteDatabaseLike) | null {
  if (cachedBuiltinCtor !== undefined) return cachedBuiltinCtor;
  try {
    const req = createRequire(import.meta.url);
    const mod = req('node:sqlite') as {
      DatabaseSync?: new (dbPath: string, opts?: SqliteOpenOptions) => SqliteDatabaseLike;
    };
    cachedBuiltinCtor = typeof mod?.DatabaseSync === 'function' ? mod.DatabaseSync : null;
  } catch {
    cachedBuiltinCtor = null;
  }
  return cachedBuiltinCtor;
}

/**
 * Registers a custom synchronous SQLite driver (e.g., Android/iOS native SQLite
 * bridge or WASM fallback on `nodejs-mobile` v18).
 */
export function registerSqliteDriver(driver: SqliteDriver): void {
  if (!driver || typeof driver.open !== 'function' || !driver.name) {
    throw new Error('registerSqliteDriver requires a driver with { name, open(dbPath, opts?) }');
  }
  customDriver = driver;
}

/** Restores the default built-in `node:sqlite` driver. */
export function resetSqliteDriver(): void {
  customDriver = null;
}

/** Returns the active SQLite driver name (`custom:<name>`, `builtin:node:sqlite`, or `unavailable`). */
export function getActiveSqliteDriverName(): string {
  if (customDriver) return `custom:${customDriver.name}`;
  return loadBuiltinNodeSqlite() ? 'builtin:node:sqlite' : 'unavailable';
}

/**
 * Opens a synchronous SQLite database using the registered mobile/custom driver
 * or Node 22+'s built-in `node:sqlite` (`DatabaseSync`).
 */
export function openSqliteDatabase(dbPath: string, opts?: SqliteOpenOptions): SqliteDatabaseLike {
  if (customDriver) {
    return customDriver.open(dbPath, opts);
  }
  const Ctor = loadBuiltinNodeSqlite();
  if (!Ctor) {
    throw new Error(
      `No SQLite driver available on Node ${process.versions.node}: built-in node:sqlite requires Node 22.5+. ` +
        'On embedded mobile runtimes (such as nodejs-mobile v18), call registerSqliteDriver(...) ' +
        'with the native SQLite bridge or WASM adapter before opening a Mnesic bank.',
    );
  }
  return opts ? new Ctor(dbPath, opts) : new Ctor(dbPath);
}

export interface MobileRuntimeProbeResult {
  readonly nodeVersion: string;
  readonly sqliteDriver: string;
  readonly sqliteAvailable: boolean;
  readonly cryptoEd25519: boolean;
  readonly cryptoX25519: boolean;
  readonly cryptoAes256Gcm: boolean;
  readonly zeroDepWsClient: true;
  readonly ready: boolean;
}

/**
 * Verifies all primitives required by a Tier-2 Mnesic mobile node:
 * Ed25519 signing, X25519 ECDH, AES-256-GCM encryption, and an active
 * synchronous SQLite driver (built-in or injected).
 */
export function probeMobileRuntimeCompatibility(): MobileRuntimeProbeResult {
  let cryptoEd25519 = false;
  try {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const msg = Buffer.from('mnesic-mobile-probe');
    const sig = crypto.sign(null, msg, privateKey);
    cryptoEd25519 = crypto.verify(null, msg, publicKey, sig);
  } catch {
    cryptoEd25519 = false;
  }

  let cryptoX25519 = false;
  try {
    const a = crypto.generateKeyPairSync('x25519');
    const b = crypto.generateKeyPairSync('x25519');
    const s1 = crypto.diffieHellman({ privateKey: a.privateKey, publicKey: b.publicKey });
    const s2 = crypto.diffieHellman({ privateKey: b.privateKey, publicKey: a.publicKey });
    cryptoX25519 = s1.length === 32 && s1.equals(s2);
  } catch {
    cryptoX25519 = false;
  }

  let cryptoAes256Gcm = false;
  try {
    const key = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const pt = Buffer.from('mnesic-gcm-probe');
    const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
    const tag = cipher.getAuthTag();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const out = Buffer.concat([decipher.update(ct), decipher.final()]);
    cryptoAes256Gcm = out.equals(pt);
  } catch {
    cryptoAes256Gcm = false;
  }

  const sqliteDriver = getActiveSqliteDriverName();
  const sqliteAvailable = sqliteDriver !== 'unavailable';

  return {
    nodeVersion: process.versions.node,
    sqliteDriver,
    sqliteAvailable,
    cryptoEd25519,
    cryptoX25519,
    cryptoAes256Gcm,
    zeroDepWsClient: true,
    ready: sqliteAvailable && cryptoEd25519 && cryptoX25519 && cryptoAes256Gcm,
  };
}
