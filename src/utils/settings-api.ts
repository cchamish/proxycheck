import { t } from './i18n';
import { readCsrfTokenFromDocumentCookie } from './ip-detector-logic';

export interface ApiResult<T> {
  ok: boolean;
  status: number;
  data: T | null;
  message: string;
}

export interface PersonalKeyState {
  name: string;
  label: string;
  saved: boolean;
}

export interface PersonalState {
  vaultExists: boolean;
  unlocked: boolean;
  kdf?: { salt: string; iterations: number; wrappedDek: string };
  passkeys: { id: string; label: string; prfSalt: string; wrappedDek: string; createdAt?: string }[];
  keys: PersonalKeyState[];
}

export interface GlobalSettingState {
  name: string;
  label: string;
  kind: string;
  saved: boolean;
  error: string | null;
  source: 'browser' | 'env' | 'default';
  envSet?: boolean;
  value?: string | null;
  envValue?: string | null;
  defaultValue?: string | null;
  updatedBy?: string;
  updatedAt?: string;
  minimum?: number;
}

export interface GlobalSection {
  id: number;
  title: string;
  settings: GlobalSettingState[];
}

export interface SettingsOverview {
  username: string;
  isAdmin: boolean;
  personal: PersonalState;
  global?: { sections: GlobalSection[] };
}

export interface SetupStatus {
  configured: boolean;
  isAdmin: boolean;
  maintainerContact: string;
  missing?: string[];
}

export function describeApiError(status: number, data: unknown): string {
  const message = (data as { message?: unknown } | null)?.message;
  if (typeof message === 'string' && message) {
    return message;
  }
  if (status === 403) {
    return t('settings-api-forbidden');
  }
  return t('settings-api-failed-http', { status });
}

async function request<T>(url: string, init: RequestInit): Promise<ApiResult<T>> {
  try {
    const res = await fetch(url, { credentials: 'same-origin', ...init });
    const data = (await res.json().catch(() => null)) as T | null;
    return { ok: res.ok, status: res.status, data, message: res.ok ? '' : describeApiError(res.status, data) };
  } catch {
    return { ok: false, status: 0, data: null, message: t('settings-api-network-error') };
  }
}

export function getJson<T>(url: string): Promise<ApiResult<T>> {
  return request<T>(url, { headers: { Accept: 'application/json' } });
}

export function postJson<T>(url: string, body: unknown): Promise<ApiResult<T>> {
  const headers: Record<string, string> = { Accept: 'application/json', 'Content-Type': 'application/json' };
  const csrf = readCsrfTokenFromDocumentCookie();
  if (csrf) {
    headers['X-CSRFToken'] = csrf;
  }
  return request<T>(url, { method: 'POST', headers, body: JSON.stringify(body) });
}

/** Turns form edits into the API's change map: '' clears nothing, null clears a saved value. */
export function buildChangeSet(edits: Record<string, string>, clears: Set<string>): Record<string, string | null> {
  const changes: Record<string, string | null> = {};
  for (const name of clears) {
    changes[name] = null;
  }
  for (const [name, value] of Object.entries(edits)) {
    if (!clears.has(name) && value.trim() !== '') {
      changes[name] = value.trim();
    }
  }
  return changes;
}
