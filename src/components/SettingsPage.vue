<template>
  <section class="settings-page" :aria-label="t('header-settings')">

    <cdx-message v-if="loadError" type="error" :inline="false">{{ loadError }}</cdx-message>
    <cdx-progress-bar v-else-if="!overview" :aria-label="t('settings-loading')" />

    <template v-else>
      <cdx-message v-if="notice" :type="noticeType" :inline="false" allow-user-dismiss @user-dismissed="notice = ''">
        {{ notice }}
      </cdx-message>

      <!-- Non-admins only have one tab, and a lone Codex tab bar still shows a scroll arrow, so they get a plain panel. -->
      <component
        :is="overview.isAdmin ? CdxTabs : 'div'"
        v-bind="overview.isAdmin ? { active: activeTab } : {}"
        @update:active="(name: string) => (activeTab = name)"
      >
        <component :is="overview.isAdmin ? CdxTab : 'div'" v-bind="overview.isAdmin ? { name: 'personal', label: t('settings-tab-personal') } : {}">
          <div class="settings-panel">
            <cdx-message type="notice" :inline="true">
              {{ t('settings-personal-notice') }}
            </cdx-message>

            <form v-if="!personal.vaultExists" class="settings-form" @submit.prevent="handleCreateVault">
              <cdx-field>
                <cdx-text-input v-model="passphrase" input-type="password" :aria-label="t('settings-vault-new-passphrase')" />
                <template #label>{{ t('settings-vault-new-passphrase') }}</template>
                <template #help-text>{{ t('settings-vault-passphrase-help') }}</template>
              </cdx-field>
              <cdx-field>
                <cdx-text-input v-model="passphraseConfirm" input-type="password" :aria-label="t('settings-vault-repeat-passphrase')" />
                <template #label>{{ t('settings-vault-repeat-passphrase') }}</template>
              </cdx-field>
              <cdx-button action="progressive" weight="primary" type="submit" :disabled="busy">{{ t('settings-vault-create') }}</cdx-button>
            </form>

            <div v-else-if="!personal.unlocked" class="settings-form">
              <cdx-message type="warning" :inline="true">{{ t('settings-vault-locked') }}</cdx-message>
              <form class="settings-form" @submit.prevent="handleUnlock">
                <cdx-field>
                  <cdx-text-input v-model="passphrase" input-type="password" :aria-label="t('settings-vault-passphrase')" />
                  <template #label>{{ t('settings-vault-passphrase') }}</template>
                </cdx-field>
                <div class="settings-row">
                  <cdx-button action="progressive" weight="primary" type="submit" :disabled="busy">{{ t('settings-vault-unlock') }}</cdx-button>
                  <cdx-button v-if="personal.passkeys.length && passkeySupported" type="button" :disabled="busy" @click="handleUnlockPasskey">
                    {{ t('settings-vault-unlock-passkey') }}
                  </cdx-button>
                </div>
              </form>
              <cdx-button action="destructive" weight="quiet" :disabled="busy" @click="handleReset">
                {{ t('settings-vault-reset') }}
              </cdx-button>
            </div>

            <template v-else>
              <cdx-table :caption="t('settings-personal-keys-caption')" :hide-caption="true" :columns="settingColumns" :data="personal.keys">
                <template #item-setting="{ row }">
                  <div class="settings-name">
                    <span>{{ settingLabel(row) }}</span>
                    <code>{{ row.name }}</code>
                    <cdx-info-chip :status="row.saved ? 'success' : 'notice'">
                      {{ row.saved ? t('settings-status-saved') : t('settings-status-not-set') }}
                    </cdx-info-chip>
                  </div>
                </template>
                <template #item-value="{ row }">
                  <cdx-text-input
                    v-model="personalEdits[row.name]"
                    input-type="password"
                    :placeholder="row.saved ? t('settings-placeholder-saved-hidden') : t('settings-placeholder-personal-not-set')"
                    :aria-label="t('settings-personal-key-aria', { label: settingLabel(row) })"
                    autocomplete="off"
                  />
                </template>
                <template #item-actions="{ row }">
                  <cdx-button v-if="row.saved" weight="quiet" action="destructive" :disabled="busy" @click="handleClearPersonal(row.name)">
                    {{ t('settings-action-remove') }}
                  </cdx-button>
                </template>
              </cdx-table>
              <div class="settings-row">
                <cdx-button action="progressive" weight="primary" :disabled="busy" @click="handleSavePersonal">
                  {{ t('settings-personal-save') }}
                </cdx-button>
              </div>

              <template v-if="passkeySupported">
                <h3>{{ t('settings-passkeys-heading') }}</h3>
                <cdx-table
                  v-if="personal.passkeys.length"
                  :caption="t('settings-passkeys-caption')"
                  :hide-caption="true"
                  :columns="passkeyColumns"
                  :data="personal.passkeys"
                >
                  <template #item-actions="{ row }">
                    <cdx-button weight="quiet" action="destructive" :disabled="busy" @click="handleRemovePasskey(row.id)">
                      {{ t('settings-action-remove') }}
                    </cdx-button>
                  </template>
                </cdx-table>
                <form class="settings-form" @submit.prevent="handleAddPasskey">
                  <cdx-field>
                    <cdx-text-input v-model="passphrase" input-type="password" :aria-label="t('settings-passkey-passphrase-aria')" />
                    <template #label>{{ t('settings-vault-passphrase') }}</template>
                  </cdx-field>
                  <cdx-field>
                    <cdx-text-input v-model="passkeyLabel" :aria-label="t('settings-passkey-name')" />
                    <template #label>{{ t('settings-passkey-name') }}</template>
                  </cdx-field>
                  <cdx-button type="submit" :disabled="busy">{{ t('settings-passkey-add') }}</cdx-button>
                </form>
              </template>
            </template>
          </div>
        </component>

        <template v-if="overview.isAdmin && overview.global">
          <cdx-tab v-for="section in overview.global.sections" :key="section.id" :name="`section-${section.id}`" :label="sectionTitle(section)">
            <div class="settings-panel">
              <cdx-message type="notice" :inline="true">
                {{ t('settings-global-notice') }}
              </cdx-message>
              <cdx-table :caption="sectionTitle(section)" :hide-caption="true" :columns="settingColumns" :data="section.settings">
                <template #item-setting="{ row }">
                  <div class="settings-name">
                    <span>{{ settingLabel(row) }}</span>
                    <code>{{ row.name }}</code>
                    <cdx-info-chip :status="sourceStatus(row)">{{ describeSource(row) }}</cdx-info-chip>
                    <cdx-message v-if="row.error" type="error" :inline="true">{{ row.error }}</cdx-message>
                  </div>
                </template>
                <template #item-value="{ row }">
                  <cdx-toggle-switch
                    v-if="row.kind === 'bool'"
                    :model-value="isOn(globalEdits[row.name] || placeholderFor(row))"
                    :aria-label="settingLabel(row)"
                    @update:model-value="(on: boolean) => (globalEdits[row.name] = String(on))"
                  />
                  <cdx-text-input
                    v-else
                    v-model="globalEdits[row.name]"
                    :input-type="isSecret(row) ? 'password' : 'text'"
                    :placeholder="placeholderFor(row)"
                    :aria-label="settingLabel(row)"
                    autocomplete="off"
                  />
                </template>
                <template #item-actions="{ row }">
                  <cdx-button v-if="row.saved" weight="quiet" action="destructive" :disabled="busy" @click="handleClearGlobal(row.name)">
                    {{ t('settings-action-use-env') }}
                  </cdx-button>
                </template>
              </cdx-table>
              <div class="settings-row">
                <cdx-button action="progressive" weight="primary" :disabled="busy" @click="handleSaveGlobal(section)">
                  {{ t('settings-global-save', { section: sectionTitle(section) }) }}
                </cdx-button>
              </div>
            </div>
          </cdx-tab>
        </template>
      </component>
    </template>
  </section>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import {
  CdxButton,
  CdxField,
  CdxInfoChip,
  CdxMessage,
  CdxProgressBar,
  CdxToggleSwitch,
  CdxTab,
  CdxTable,
  CdxTabs,
  CdxTextInput,
  type TableColumn,
} from '@wikimedia/codex';
import { useI18n, type MessageKey } from '../utils/i18n';
import {
  buildChangeSet,
  getJson,
  postJson,
  type ApiResult,
  type GlobalSection,
  type GlobalSettingState,
  type PersonalState,
  type SettingsOverview,
} from '../utils/settings-api';
import {
  createVaultPayload,
  isPasskeySupported,
  registerPasskey,
  unlockWithPasskey,
  unlockWithPassphrase,
} from '../utils/vault-crypto';

const { t } = useI18n();
const emit = defineEmits<{ (e: 'unauthorised'): void }>();

const SECTION_TITLE_KEYS: Record<number, MessageKey> = {
  4: 'settings-section-4',
  5: 'settings-section-5',
  6: 'settings-section-6',
  7: 'settings-section-7',
  8: 'settings-section-8',
  9: 'settings-section-9',
  10: 'settings-section-10',
};

const SETTING_LABEL_KEYS: Record<string, MessageKey> = {
  MAXMIND_ACCOUNT_ID: 'settings-item-maxmind-account-id',
  MAXMIND_LICENSE_KEY: 'settings-item-maxmind-license-key',
  DETECT_USER_RPM_LIMIT: 'settings-item-detect-user-rpm-limit',
  DETECT_GLOBAL_RPM_LIMIT: 'settings-item-detect-global-rpm-limit',
  DETECT_BATCH_USER_RPM_LIMIT: 'settings-item-detect-batch-user-rpm-limit',
  DETECT_BATCH_GLOBAL_RPM_LIMIT: 'settings-item-detect-batch-global-rpm-limit',
  RANGEBLOCK_USER_RPM_LIMIT: 'settings-item-rangeblock-user-rpm-limit',
  RANGEBLOCK_GLOBAL_RPM_LIMIT: 'settings-item-rangeblock-global-rpm-limit',
  GADGET_TOKEN_USER_RPM_LIMIT: 'settings-item-gadget-token-user-rpm-limit',
  GADGET_TOKEN_GLOBAL_RPM_LIMIT: 'settings-item-gadget-token-global-rpm-limit',
  REFRESH_USER_RPM_LIMIT: 'settings-item-refresh-user-rpm-limit',
  REFRESH_USER_RPH_LIMIT: 'settings-item-refresh-user-rph-limit',
  REFRESH_GLOBAL_RPM_LIMIT: 'settings-item-refresh-global-rpm-limit',
  PROVIDER_STATIC_CACHE_TTL_SECONDS: 'settings-item-provider-static-cache-ttl-seconds',
  PROVIDER_DYNAMIC_CACHE_TTL_SECONDS: 'settings-item-provider-dynamic-cache-ttl-seconds',
  GETIPINTEL_STABLE_CACHE_TTL_SECONDS: 'settings-item-getipintel-stable-cache-ttl-seconds',
  PROVIDER_COOLDOWN_DEFAULT_SECONDS: 'settings-item-provider-cooldown-default-seconds',
  PROVIDER_COOLDOWN_MIN_SECONDS: 'settings-item-provider-cooldown-min-seconds',
  PROVIDER_COOLDOWN_MAX_SECONDS: 'settings-item-provider-cooldown-max-seconds',
  DNS_QUERY_TIMEOUT_SECONDS: 'settings-item-dns-query-timeout-seconds',
  DNS_QUERY_LIFETIME_SECONDS: 'settings-item-dns-query-lifetime-seconds',
  ENABLE_L2_TOOLSDB_CACHE: 'settings-item-enable-l2-toolsdb-cache',
  CACHE_SWR_STALE_DAYS: 'settings-item-cache-swr-stale-days',
  RANGEBLOCK_REALTIME_WIKIS: 'settings-item-rangeblock-realtime-wikis',
  STOPFORUMSPAM_TOXIC_CIDR_PATH: 'settings-item-stopforumspam-toxic-cidr-path',
  STOPFORUMSPAM_LISTED_90_PATH: 'settings-item-stopforumspam-listed-90-path',
  STOPFORUMSPAM_LISTED_1_PATH: 'settings-item-stopforumspam-listed-1-path',
  STOPFORUMSPAM_SQLITE_PATH: 'settings-item-stopforumspam-sqlite-path',
  OPENASN_MMDB_PATH: 'settings-item-openasn-mmdb-path',
  SHARED_CIDRS_BIN_PATH: 'settings-item-shared-cidrs-bin-path',
  HOSTING_ASN_RULES_PATH: 'settings-item-hosting-asn-rules-path',
  OFFLINE_DB_MAXMIND_STALE_SECONDS: 'settings-item-offline-db-maxmind-stale-seconds',
  OFFLINE_DB_SFS_TOXIC_STALE_SECONDS: 'settings-item-offline-db-sfs-toxic-stale-seconds',
  OFFLINE_DB_SFS_90_STALE_SECONDS: 'settings-item-offline-db-sfs-90-stale-seconds',
  OFFLINE_DB_SFS_1_STALE_SECONDS: 'settings-item-offline-db-sfs-1-stale-seconds',
  OFFLINE_DB_OPENASN_STALE_SECONDS: 'settings-item-offline-db-openasn-stale-seconds',
  OFFLINE_DB_SHARED_CIDRS_STALE_SECONDS: 'settings-item-offline-db-shared-cidrs-stale-seconds',
  OFFLINE_DB_RULES_STALE_SECONDS: 'settings-item-offline-db-rules-stale-seconds',
  HOSTING_ASNS: 'settings-item-hosting-asns',
  HOSTING_ORG_KEYWORDS: 'settings-item-hosting-org-keywords',
};

const overview = ref<SettingsOverview | null>(null);
const loadError = ref('');
const notice = ref('');
const noticeType = ref<'success' | 'error'>('success');
const busy = ref(false);
const passphrase = ref('');
const passphraseConfirm = ref('');
const passkeyLabel = ref('');
const personalEdits = reactive<Record<string, string>>({});
const globalEdits = reactive<Record<string, string>>({});
const passkeySupported = isPasskeySupported();
const activeTab = ref('personal');
const settingColumns = computed<TableColumn[]>(() => [
  { id: 'setting', label: t('settings-col-setting'), minWidth: '260px' },
  { id: 'value', label: t('settings-col-value'), minWidth: '240px' },
  { id: 'actions', label: '' },
]);
const passkeyColumns = computed<TableColumn[]>(() => [
  { id: 'label', label: t('settings-col-passkey-name') },
  { id: 'createdAt', label: t('settings-col-passkey-added') },
  { id: 'actions', label: '' },
]);
const isOn = (text: string): boolean => ['1', 'true', 'yes', 'on'].includes(text.trim().toLowerCase());

const personal = computed<PersonalState>(
  () => overview.value?.personal ?? { vaultExists: false, unlocked: false, passkeys: [], keys: [] }
);

function sectionTitle(section: GlobalSection): string {
  const key = SECTION_TITLE_KEYS[section.id];
  return key ? t(key) : section.title;
}

function settingLabel(item: { name: string; label: string }): string {
  const key = SETTING_LABEL_KEYS[item.name];
  if (key) return t(key);
  if (item.label.endsWith(' credential')) {
    return t('settings-label-provider-credential', { provider: item.label.slice(0, -' credential'.length) });
  }
  if (item.label.endsWith(' requests per minute')) {
    return t('settings-label-provider-rpm', { provider: item.label.slice(0, -' requests per minute'.length) });
  }
  if (item.label.endsWith(' requests per day')) {
    return t('settings-label-provider-daily', { provider: item.label.slice(0, -' requests per day'.length) });
  }
  if (item.label.startsWith('Use ')) {
    return t('settings-label-use-source', { provider: item.label.slice('Use '.length) });
  }
  return item.label;
}

function isSecret(item: GlobalSettingState): boolean {
  return item.kind === 'secret';
}

function describeSource(item: GlobalSettingState): string {
  if (item.source === 'browser') {
    return item.updatedBy ? t('settings-source-browser-by', { user: item.updatedBy }) : t('settings-source-browser');
  }
  return item.source === 'env' ? t('settings-source-env') : t('settings-source-default');
}

function sourceStatus(item: GlobalSettingState): 'success' | 'notice' | 'error' {
  if (item.error) return 'error';
  return item.source === 'browser' ? 'success' : 'notice';
}

function placeholderFor(item: GlobalSettingState): string {
  if (isSecret(item)) {
    if (item.saved) return t('settings-placeholder-saved-hidden');
    return item.envSet ? t('settings-placeholder-env-set') : t('settings-status-not-set');
  }
  if (item.saved && item.value != null) return item.value;
  return item.envValue ?? item.defaultValue ?? '';
}

function flash(message: string, type: 'success' | 'error' = 'success'): void {
  notice.value = message;
  noticeType.value = type;
}

function clearSecretsFromMemory(): void {
  passphrase.value = '';
  passphraseConfirm.value = '';
  for (const k of Object.keys(personalEdits)) delete personalEdits[k];
}

async function load(): Promise<void> {
  const res = await getJson<SettingsOverview>('/api/v1/settings/');
  if (res.status === 403) {
    emit('unauthorised');
    loadError.value = t('settings-error-forbidden');
    return;
  }
  if (!res.ok || !res.data) {
    loadError.value = res.message || t('settings-error-load');
    return;
  }
  overview.value = res.data;
}

async function run<T>(action: () => Promise<ApiResult<T>>, success: string): Promise<ApiResult<T> | null> {
  busy.value = true;
  try {
    const res = await action();
    if (!res.ok) {
      flash(res.message, 'error');
      return null;
    }
    flash(success);
    return res;
  } catch (err) {
    flash(err instanceof Error ? err.message : t('settings-error-generic'), 'error');
    return null;
  } finally {
    busy.value = false;
  }
}

function applyPersonal(res: ApiResult<{ personal?: PersonalState }> | null): void {
  if (res?.data?.personal && overview.value) {
    overview.value = { ...overview.value, personal: res.data.personal };
  }
}

async function handleCreateVault(): Promise<void> {
  if (!passphrase.value) return flash(t('settings-error-enter-passphrase'), 'error');
  if (passphrase.value !== passphraseConfirm.value) return flash(t('settings-error-passphrase-mismatch'), 'error');
  const res = await run(
    async () => postJson<{ personal: PersonalState }>('/api/v1/settings/vault/create/', await createVaultPayload(passphrase.value)),
    t('settings-notice-vault-created')
  );
  applyPersonal(res);
  if (res) clearSecretsFromMemory();
}

async function handleUnlock(): Promise<void> {
  const kdf = personal.value.kdf;
  if (!kdf) return;
  const res = await run(
    async () => postJson<{ personal: PersonalState }>('/api/v1/settings/vault/unlock/', { dek: await unlockWithPassphrase(passphrase.value, kdf) }),
    t('settings-notice-vault-unlocked')
  );
  applyPersonal(res);
  if (res) clearSecretsFromMemory();
}

async function handleUnlockPasskey(): Promise<void> {
  const res = await run(
    async () => postJson<{ personal: PersonalState }>('/api/v1/settings/vault/unlock/', { dek: await unlockWithPasskey(personal.value.passkeys) }),
    t('settings-notice-vault-unlocked-passkey')
  );
  applyPersonal(res);
}

async function handleReset(): Promise<void> {
  if (!window.confirm(t('settings-confirm-vault-reset'))) return;
  applyPersonal(await run(() => postJson<{ personal: PersonalState }>('/api/v1/settings/vault/reset/', { confirm: 'RESET' }), t('settings-notice-vault-deleted')));
}

async function savePersonal(values: Record<string, string | null>, success: string): Promise<void> {
  if (!Object.keys(values).length) return flash(t('settings-error-nothing-to-save'), 'error');
  const res = await run(() => postJson<{ personal: PersonalState }>('/api/v1/settings/personal/', { values }), success);
  applyPersonal(res);
  if (res) clearSecretsFromMemory();
}

function handleSavePersonal(): Promise<void> {
  return savePersonal(buildChangeSet({ ...personalEdits }, new Set()), t('settings-notice-personal-saved'));
}

function handleClearPersonal(name: string): Promise<void> {
  return savePersonal({ [name]: null }, t('settings-notice-personal-removed'));
}

async function handleAddPasskey(): Promise<void> {
  const kdf = personal.value.kdf;
  if (!kdf || !overview.value) return;
  const username = overview.value.username;
  const res = await run(async () => {
    const dek = await unlockWithPassphrase(passphrase.value, kdf);
    return postJson<{ personal: PersonalState }>(
      '/api/v1/settings/vault/passkeys/',
      await registerPasskey(username, dek, passkeyLabel.value || t('settings-passkey-default-name'))
    );
  }, t('settings-notice-passkey-added'));
  applyPersonal(res);
  if (res) {
    clearSecretsFromMemory();
    passkeyLabel.value = '';
  }
}

async function handleRemovePasskey(id: string): Promise<void> {
  applyPersonal(await run(() => postJson<{ personal: PersonalState }>('/api/v1/settings/vault/passkeys/remove/', { id }), t('settings-notice-passkey-removed')));
}

async function saveGlobal(values: Record<string, string | null>, success: string): Promise<void> {
  if (!Object.keys(values).length) return flash(t('settings-error-nothing-to-save'), 'error');
  const res = await run(() => postJson<{ global: SettingsOverview['global'] }>('/api/v1/settings/global/', { values }), success);
  if (res?.data?.global && overview.value) {
    overview.value = { ...overview.value, global: res.data.global };
    for (const name of Object.keys(values)) delete globalEdits[name];
  }
}

function handleSaveGlobal(section: GlobalSection): Promise<void> {
  const names = new Set(section.settings.map((s) => s.name));
  const edits = Object.fromEntries(Object.entries(globalEdits).filter(([name]) => names.has(name)));
  return saveGlobal(buildChangeSet(edits, new Set()), t('settings-notice-global-saved', { section: sectionTitle(section) }));
}

function handleClearGlobal(name: string): Promise<void> {
  return saveGlobal({ [name]: null }, t('settings-notice-global-removed'));
}

onMounted(load);
</script>

<style scoped>
.settings-page {
  max-width: 1080px;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.settings-row {
  display: flex;
  gap: 8px;
  align-items: center;
  flex-wrap: wrap;
}
.settings-panel {
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding-top: 16px;
}
.settings-form {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: var(--spacing-75);
  max-width: 520px;
}
.settings-form > .cdx-field,
.settings-form > form {
  align-self: stretch;
}
.settings-name {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 4px;
}
</style>
