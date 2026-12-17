"use client";

/**
 * 登录页「记住密码」的本机凭据存储。
 *
 * 硬约束：localStorage 里不允许出现明文口令。
 * - 安全上下文（https / localhost / 127.0.0.1）有 crypto.subtle：AES-GCM 加密，
 *   密钥以 **non-extractable** CryptoKey 存进 IndexedDB —— 密文在 localStorage，
 *   密钥无法被导出成字节，只能在本源内被 FIPS 机制使用。
 * - 非安全上下文（内网 http://ip:8091 访问，subtle 为 undefined）：退化为
 *   随机密钥 XOR 混淆。它只防「顺手 cat 一下 localStorage 就看到密码」，
 *   不构成真正的机密性，仅供内网自建场景兜底。
 *
 * 任一环节读不出来（换浏览器、清过站点数据、密钥丢失）都静默清空并返回 null，
 * 绝不让记住密码影响正常登录。
 */

const RECORD_KEY = "rapier_login_remember";
const DB_NAME = "rapier-secure";
const DB_STORE = "keys";
const KEY_ID = "login-credentials";
const RECORD_VERSION = 1;

export interface RememberedCredentials {
  username: string;
  password: string;
}

interface StoredRecord {
  v: number;
  mode: "aes" | "xor";
  /** aes 模式为 base64(iv)；xor 模式为 base64(key) */
  nonce: string;
  /** base64(密文) */
  data: string;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function subtleAvailable(): boolean {
  return typeof window !== "undefined" && typeof globalThis.crypto?.subtle !== "undefined";
}

function openDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(DB_STORE)) req.result.createObjectStore(DB_STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet<T>(id: string): Promise<T | null> {
  const db = await openDB();
  try {
    return await new Promise<T | null>((resolve, reject) => {
      const tx = db.transaction(DB_STORE, "readonly");
      const req = tx.objectStore(DB_STORE).get(id);
      req.onsuccess = () => resolve((req.result as T | undefined) ?? null);
      req.onerror = () => reject(req.error);
    });
  } finally {
    db.close();
  }
}

async function idbPut(id: string, value: unknown): Promise<void> {
  const db = await openDB();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(DB_STORE, "readwrite");
      tx.objectStore(DB_STORE).put(value, id);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

async function idbDelete(id: string): Promise<void> {
  try {
    const db = await openDB();
    try {
      await new Promise<void>((resolve) => {
        const tx = db.transaction(DB_STORE, "readwrite");
        tx.objectStore(DB_STORE).delete(id);
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
        tx.onabort = () => resolve();
      });
    } finally {
      db.close();
    }
  } catch {
    /* IndexedDB 不可用，忽略 */
  }
}

async function getAesKey(create: boolean): Promise<CryptoKey | null> {
  try {
    const existing = await idbGet<CryptoKey>(KEY_ID);
    if (existing) return existing;
    if (!create) return null;
    // extractable=false：密钥一旦落库就再也导不出原始字节。
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    await idbPut(KEY_ID, key);
    return key;
  } catch {
    return null;
  }
}

function xorBytes(payload: Uint8Array, key: Uint8Array): Uint8Array {
  const out = new Uint8Array(payload.length);
  for (let i = 0; i < payload.length; i++) out[i] = payload[i] ^ key[i % key.length];
  return out;
}

/** 本机是否存在「记住密码」记录（同步，用于首帧回填勾选态，不解密）。 */
export function hasRememberedCredentials(): boolean {
  if (typeof window === "undefined") return false;
  try {
    return window.localStorage.getItem(RECORD_KEY) !== null;
  } catch {
    return false;
  }
}

export async function readRememberedCredentials(): Promise<RememberedCredentials | null> {
  if (typeof window === "undefined") return null;

  let record: StoredRecord;
  try {
    const raw = window.localStorage.getItem(RECORD_KEY);
    if (!raw) return null;
    record = JSON.parse(raw) as StoredRecord;
  } catch {
    return null;
  }

  try {
    if (record.v !== RECORD_VERSION) throw new Error("version mismatch");

    let plain: Uint8Array;
    if (record.mode === "aes") {
      const key = await getAesKey(false);
      if (!key) throw new Error("missing key");
      plain = new Uint8Array(
        await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromBase64(record.nonce) }, key, fromBase64(record.data)),
      );
    } else {
      plain = xorBytes(fromBase64(record.data), fromBase64(record.nonce));
    }

    const parsed = JSON.parse(decoder.decode(plain)) as Partial<RememberedCredentials>;
    if (!parsed.username || !parsed.password) throw new Error("incomplete record");
    return { username: parsed.username, password: parsed.password };
  } catch {
    // 密钥换了 / 记录被篡改 / 版本升级：直接作废，避免半坏状态反复报错。
    await clearRememberedCredentials();
    return null;
  }
}

export async function saveRememberedCredentials(credentials: RememberedCredentials): Promise<void> {
  if (typeof window === "undefined") return;

  const payload = encoder.encode(JSON.stringify(credentials));
  const record = await (async (): Promise<StoredRecord | null> => {
    if (subtleAvailable()) {
      const key = await getAesKey(true);
      if (key) {
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const data = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, payload));
        return { v: RECORD_VERSION, mode: "aes", nonce: toBase64(iv), data: toBase64(data) };
      }
    }
    // 降级：无 subtle（http 内网）时用随机密钥做流混淆，并显式标记强度较低。
    const key = crypto.getRandomValues(new Uint8Array(32));
    return { v: RECORD_VERSION, mode: "xor", nonce: toBase64(key), data: toBase64(xorBytes(payload, key)) };
  })();

  if (!record) return;
  try {
    window.localStorage.setItem(RECORD_KEY, JSON.stringify(record));
  } catch {
    /* 隐私模式/配额满：记住失败不影响登录 */
  }
}

export async function clearRememberedCredentials(): Promise<void> {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.removeItem(RECORD_KEY);
  } catch {
    /* ignore */
  }
  await idbDelete(KEY_ID);
}
