/**
 * Client-side envelope encryption for the personal API-key vault.
 * A random 256-bit DEK is wrapped with AES-GCM under a key derived from either a passphrase
 * (PBKDF2-SHA256) or a passkey's WebAuthn PRF output (HKDF-SHA256). Only wrapped copies reach the server.
 */

import { t } from './i18n';

export const DEFAULT_PBKDF2_ITERATIONS = 600_000;
const DEK_BYTES = 32;
const IV_BYTES = 12;
const PRF_INFO = new TextEncoder().encode('proxycheck-vault-prf-v1');

export interface VaultKdf {
  salt: string;
  iterations: number;
  wrappedDek: string;
}

export interface VaultCreatePayload extends VaultKdf {
  dek: string;
}

export interface PasskeyRecord {
  id: string;
  label?: string;
  prfSalt: string;
  wrappedDek: string;
}

export class VaultCryptoError extends Error {}

function subtle(): SubtleCrypto {
  const api = globalThis.crypto?.subtle;
  if (!api) {
    throw new VaultCryptoError(t('settings-vault-error-no-webcrypto'));
  }
  return api;
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64ToBytes(value: string): Uint8Array<ArrayBuffer> {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new VaultCryptoError(t('settings-vault-error-invalid-base64'));
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export async function derivePassphraseKey(passphrase: string, salt: Uint8Array<ArrayBuffer>, iterations: number): Promise<CryptoKey> {
  if (!passphrase) {
    throw new VaultCryptoError(t('settings-vault-error-enter-passphrase'));
  }
  const material = await subtle().importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return subtle().deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function derivePrfKey(prfOutput: ArrayBuffer | Uint8Array<ArrayBuffer>, prfSalt: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const material = await subtle().importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  return subtle().deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: prfSalt, info: PRF_INFO },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function wrapDek(wrappingKey: CryptoKey, dek: Uint8Array<ArrayBuffer>): Promise<string> {
  const iv = randomBytes(IV_BYTES);
  const ciphertext = new Uint8Array(await subtle().encrypt({ name: 'AES-GCM', iv }, wrappingKey, dek));
  const out = new Uint8Array(IV_BYTES + ciphertext.length);
  out.set(iv);
  out.set(ciphertext, IV_BYTES);
  return bytesToBase64(out);
}

export async function unwrapDek(wrappingKey: CryptoKey, wrapped: string): Promise<Uint8Array<ArrayBuffer>> {
  const raw = base64ToBytes(wrapped);
  if (raw.length <= IV_BYTES) {
    throw new VaultCryptoError(t('settings-vault-error-malformed-key'));
  }
  try {
    const plain = await subtle().decrypt({ name: 'AES-GCM', iv: raw.slice(0, IV_BYTES) }, wrappingKey, raw.slice(IV_BYTES));
    const dek = new Uint8Array(plain);
    if (dek.length !== DEK_BYTES) {
      throw new VaultCryptoError(t('settings-vault-error-malformed-key'));
    }
    return dek;
  } catch (err) {
    if (err instanceof VaultCryptoError) {
      throw err;
    }
    throw new VaultCryptoError(t('settings-vault-error-wrong-credential'));
  }
}

export async function createVaultPayload(
  passphrase: string,
  iterations: number = DEFAULT_PBKDF2_ITERATIONS
): Promise<VaultCreatePayload> {
  const dek = randomBytes(DEK_BYTES);
  const salt = randomBytes(16);
  const kek = await derivePassphraseKey(passphrase, salt, iterations);
  return { salt: bytesToBase64(salt), iterations, wrappedDek: await wrapDek(kek, dek), dek: bytesToBase64(dek) };
}

export async function unlockWithPassphrase(passphrase: string, kdf: VaultKdf): Promise<string> {
  const kek = await derivePassphraseKey(passphrase, base64ToBytes(kdf.salt), kdf.iterations);
  return bytesToBase64(await unwrapDek(kek, kdf.wrappedDek));
}

export async function wrapDekWithPrf(dekBase64: string, prfOutput: ArrayBuffer, prfSalt: Uint8Array<ArrayBuffer>): Promise<string> {
  return wrapDek(await derivePrfKey(prfOutput, prfSalt), base64ToBytes(dekBase64));
}

export async function unwrapDekWithPrf(record: PasskeyRecord, prfOutput: ArrayBuffer): Promise<string> {
  const key = await derivePrfKey(prfOutput, base64ToBytes(record.prfSalt));
  return bytesToBase64(await unwrapDek(key, record.wrappedDek));
}

type PrfResults = { prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } } };

function readPrfOutput(credential: PublicKeyCredential): ArrayBuffer | undefined {
  return (credential.getClientExtensionResults() as PrfResults).prf?.results?.first;
}

export function isPasskeySupported(): boolean {
  return typeof window !== 'undefined' && typeof window.PublicKeyCredential === 'function' && !!navigator.credentials;
}

async function evaluatePrf(credentialIds: string[], prfSalt: Uint8Array<ArrayBuffer>): Promise<{ id: string; output: ArrayBuffer }> {
  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(32),
      rpId: window.location.hostname,
      allowCredentials: credentialIds.map((id) => ({ type: 'public-key' as const, id: base64ToBytes(id) })),
      userVerification: 'required',
      extensions: { prf: { eval: { first: prfSalt } } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  const output = assertion ? readPrfOutput(assertion) : undefined;
  if (!assertion || !output) {
    throw new VaultCryptoError(t('settings-vault-error-no-prf'));
  }
  return { id: bytesToBase64Url(new Uint8Array(assertion.rawId)), output };
}

/** Registers a new passkey and wraps the unlocked DEK with its PRF output. */
export async function registerPasskey(username: string, dekBase64: string, label: string): Promise<PasskeyRecord> {
  const created = (await navigator.credentials.create({
    publicKey: {
      challenge: randomBytes(32),
      rp: { name: 'Proxycheck', id: window.location.hostname },
      user: { id: randomBytes(16), name: username, displayName: username },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      extensions: { prf: {} } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!created) {
    throw new VaultCryptoError(t('settings-vault-error-passkey-cancelled'));
  }
  const id = bytesToBase64Url(new Uint8Array(created.rawId));
  const prfSalt = randomBytes(32);
  const { output } = await evaluatePrf([id], prfSalt);
  return { id, label, prfSalt: bytesToBase64(prfSalt), wrappedDek: await wrapDekWithPrf(dekBase64, output, prfSalt) };
}

/** Unlocks with whichever registered passkey the user picks. */
export async function unlockWithPasskey(records: PasskeyRecord[]): Promise<string> {
  for (const record of records) {
    try {
      const { output } = await evaluatePrf([record.id], base64ToBytes(record.prfSalt));
      return await unwrapDekWithPrf(record, output);
    } catch (err) {
      if (records.length === 1) {
        throw err;
      }
    }
  }
  throw new VaultCryptoError(t('settings-vault-error-passkey-unlock-failed'));
}
