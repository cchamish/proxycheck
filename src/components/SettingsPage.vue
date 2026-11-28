<template>
  <section class="settings-page" aria-label="Settings">

    <cdx-message v-if="loadError" type="error" :inline="false">{{ loadError }}</cdx-message>
    <cdx-progress-bar v-else-if="!overview" aria-label="Loading settings" />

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
        <component :is="overview.isAdmin ? CdxTab : 'div'" v-bind="overview.isAdmin ? { name: 'personal', label: 'My API keys' } : {}">
          <div class="settings-panel">
            <cdx-message type="notice" :inline="true">
              Keys saved here are used only for your own lookups and override the shared keys. They are encrypted in
              your browser with a vault passphrase (or a passkey) that the server never sees. If a saved key is wrong,
              or the vault is locked on this device, that provider fails for you instead of falling back to the shared key.
            </cdx-message>

            <form v-if="!personal.vaultExists" class="settings-form" @submit.prevent="handleCreateVault">
              <cdx-field>
                <cdx-text-input v-model="passphrase" input-type="password" aria-label="New vault passphrase" />
                <template #label>New vault passphrase</template>
                <template #help-text>ANYTHING</template>
              </cdx-field>
              <cdx-field>
                <cdx-text-input v-model="passphraseConfirm" input-type="password" aria-label="Repeat vault passphrase" />
                <template #label>Repeat passphrase</template>
              </cdx-field>
              <cdx-button action="progressive" weight="primary" type="submit" :disabled="busy">Create my vault</cdx-button>
            </form>

            <div v-else-if="!personal.unlocked" class="settings-form">
              <cdx-message type="warning" :inline="true">Your vault is locked on this device.</cdx-message>
              <form class="settings-form" @submit.prevent="handleUnlock">
                <cdx-field>
                  <cdx-text-input v-model="passphrase" input-type="password" aria-label="Vault passphrase" />
                  <template #label>Vault passphrase</template>
                </cdx-field>
                <div class="settings-row">
                  <cdx-button action="progressive" weight="primary" type="submit" :disabled="busy">Unlock</cdx-button>
                  <cdx-button v-if="personal.passkeys.length && passkeySupported" type="button" :disabled="busy" @click="handleUnlockPasskey">
                    Unlock with passkey
                  </cdx-button>
                </div>
              </form>
              <cdx-button action="destructive" weight="quiet" :disabled="busy" @click="handleReset">
                Forgot passphrase? Reset vault (deletes my keys)
              </cdx-button>
            </div>

            <template v-else>
              <cdx-table caption="My provider API keys" :hide-caption="true" :columns="settingColumns" :data="personal.keys">
                <template #item-setting="{ row }">
                  <div class="settings-name">
                    <span>{{ row.label }}</span>
                    <code>{{ row.name }}</code>
                    <cdx-info-chip :status="row.saved ? 'success' : 'notice'">{{ row.saved ? 'Saved' : 'Not set' }}</cdx-info-chip>
                  </div>
                </template>
                <template #item-value="{ row }">
                  <cdx-text-input
                    v-model="personalEdits[row.name]"
                    input-type="password"
                    :placeholder="row.saved ? 'Saved (hidden) — type to replace' : 'Not set (shared key is used)'"
                    :aria-label="`Personal ${row.label}`"
                    autocomplete="off"
                  />
                </template>
                <template #item-actions="{ row }">
                  <cdx-button v-if="row.saved" weight="quiet" action="destructive" :disabled="busy" @click="handleClearPersonal(row.name)">
                    Remove
                  </cdx-button>
                </template>
              </cdx-table>
              <div class="settings-row">
                <cdx-button action="progressive" weight="primary" :disabled="busy" @click="handleSavePersonal">Save my keys</cdx-button>
              </div>

              <template v-if="passkeySupported">
                <h3>Passkeys</h3>
                <cdx-table
                  v-if="personal.passkeys.length"
                  caption="Registered passkeys"
                  :hide-caption="true"
                  :columns="passkeyColumns"
                  :data="personal.passkeys"
                >
                  <template #item-actions="{ row }">
                    <cdx-button weight="quiet" action="destructive" :disabled="busy" @click="handleRemovePasskey(row.id)">Remove</cdx-button>
                  </template>
                </cdx-table>
                <form class="settings-form" @submit.prevent="handleAddPasskey">
                  <cdx-field>
                    <cdx-text-input v-model="passphrase" input-type="password" aria-label="Vault passphrase for passkey" />
                    <template #label>Vault passphrase</template>
                  </cdx-field>
                  <cdx-field>
                    <cdx-text-input v-model="passkeyLabel" aria-label="Passkey name" />
                    <template #label>Passkey name</template>
                  </cdx-field>
                  <cdx-button type="submit" :disabled="busy">Add passkey</cdx-button>
                </form>
              </template>
            </template>
          </div>
        </component>

        <template v-if="overview.isAdmin && overview.global">
          <cdx-tab v-for="section in overview.global.sections" :key="section.id" :name="`section-${section.id}`" :label="section.title">
            <div class="settings-panel">
              <cdx-message type="notice" :inline="true">
                Shared by all users. A value saved here replaces the environment variable, even if it is wrong.
                Remove it to use the environment variable or default again.
              </cdx-message>
              <cdx-table :caption="section.title" :hide-caption="true" :columns="settingColumns" :data="section.settings">
                <template #item-setting="{ row }">
                  <div class="settings-name">
                    <span>{{ row.label }}</span>
                    <code>{{ row.name }}</code>
                    <cdx-info-chip :status="sourceStatus(row)">{{ describeSource(row) }}</cdx-info-chip>
                    <cdx-message v-if="row.error" type="error" :inline="true">{{ row.error }}</cdx-message>
                  </div>
                </template>
                <template #item-value="{ row }">
                  <cdx-toggle-switch
                    v-if="row.kind === 'bool'"
                    :model-value="isOn(globalEdits[row.name] || placeholderFor(row))"
                    :aria-label="row.label"
                    @update:model-value="(on: boolean) => (globalEdits[row.name] = String(on))"
                  />
                  <cdx-text-input
                    v-else
                    v-model="globalEdits[row.name]"
                    :input-type="isSecret(row) ? 'password' : 'text'"
                    :placeholder="placeholderFor(row)"
                    :aria-label="row.label"
                    autocomplete="off"
                  />
                </template>
                <template #item-actions="{ row }">
                  <cdx-button v-if="row.saved" weight="quiet" action="destructive" :disabled="busy" @click="handleClearGlobal(row.name)">
                    Use env
                  </cdx-button>
                </template>
              </cdx-table>
              <div class="settings-row">
                <cdx-button action="progressive" weight="primary" :disabled="busy" @click="handleSaveGlobal(section)">
                  Save {{ section.title }}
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

const emit = defineEmits<{ (e: 'unauthorised'): void }>();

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
const settingColumns: TableColumn[] = [
  { id: 'setting', label: 'Setting', minWidth: '260px' },
  { id: 'value', label: 'Value', minWidth: '240px' },
  { id: 'actions', label: '' },
];
const passkeyColumns: TableColumn[] = [
  { id: 'label', label: 'Name' },
  { id: 'createdAt', label: 'Added' },
  { id: 'actions', label: '' },
];
const isOn = (text: string): boolean => ['1', 'true', 'yes', 'on'].includes(text.trim().toLowerCase());

const personal = computed<PersonalState>(
  () => overview.value?.personal ?? { vaultExists: false, unlocked: false, passkeys: [], keys: [] }
);

function isSecret(item: GlobalSettingState): boolean {
  return item.kind === 'secret';
}

function describeSource(item: GlobalSettingState): string {
  if (item.source === 'browser') {
    return item.updatedBy ? `Set here by ${item.updatedBy}` : 'Set here';
  }
  return item.source === 'env' ? 'From environment variable' : 'Using default';
}

function sourceStatus(item: GlobalSettingState): 'success' | 'notice' | 'error' {
  if (item.error) return 'error';
  return item.source === 'browser' ? 'success' : 'notice';
}

function placeholderFor(item: GlobalSettingState): string {
  if (isSecret(item)) {
    if (item.saved) return 'Saved (hidden) — type to replace';
    return item.envSet ? 'Set in environment — type to override' : 'Not set';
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
    loadError.value = 'You do not have permission to open Settings.';
    return;
  }
  if (!res.ok || !res.data) {
    loadError.value = res.message || 'Settings could not be loaded.';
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
    flash(err instanceof Error ? err.message : 'Something went wrong.', 'error');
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
  if (!passphrase.value) return flash('Enter a passphrase.', 'error');
  if (passphrase.value !== passphraseConfirm.value) return flash('The passphrases do not match.', 'error');
  const res = await run(async () => postJson<{ personal: PersonalState }>('/api/v1/settings/vault/create/', await createVaultPayload(passphrase.value)), 'Vault created and unlocked on this device.');
  applyPersonal(res);
  if (res) clearSecretsFromMemory();
}

async function handleUnlock(): Promise<void> {
  const kdf = personal.value.kdf;
  if (!kdf) return;
  const res = await run(async () => postJson<{ personal: PersonalState }>('/api/v1/settings/vault/unlock/', { dek: await unlockWithPassphrase(passphrase.value, kdf) }), 'Vault unlocked on this device.');
  applyPersonal(res);
  if (res) clearSecretsFromMemory();
}

async function handleUnlockPasskey(): Promise<void> {
  const res = await run(async () => postJson<{ personal: PersonalState }>('/api/v1/settings/vault/unlock/', { dek: await unlockWithPasskey(personal.value.passkeys) }), 'Vault unlocked with passkey.');
  applyPersonal(res);
}

async function handleReset(): Promise<void> {
  if (!window.confirm('Delete your vault and all your personal API keys?')) return;
  applyPersonal(await run(() => postJson<{ personal: PersonalState }>('/api/v1/settings/vault/reset/', { confirm: 'RESET' }), 'Vault deleted.'));
}

async function savePersonal(values: Record<string, string | null>, success: string): Promise<void> {
  if (!Object.keys(values).length) return flash('Nothing to save.', 'error');
  const res = await run(() => postJson<{ personal: PersonalState }>('/api/v1/settings/personal/', { values }), success);
  applyPersonal(res);
  if (res) clearSecretsFromMemory();
}

function handleSavePersonal(): Promise<void> {
  return savePersonal(buildChangeSet({ ...personalEdits }, new Set()), 'Your keys were saved.');
}

function handleClearPersonal(name: string): Promise<void> {
  return savePersonal({ [name]: null }, 'Key removed.');
}

async function handleAddPasskey(): Promise<void> {
  const kdf = personal.value.kdf;
  if (!kdf || !overview.value) return;
  const username = overview.value.username;
  const res = await run(async () => {
    const dek = await unlockWithPassphrase(passphrase.value, kdf);
    return postJson<{ personal: PersonalState }>('/api/v1/settings/vault/passkeys/', await registerPasskey(username, dek, passkeyLabel.value || 'Passkey'));
  }, 'Passkey added.');
  applyPersonal(res);
  if (res) {
    clearSecretsFromMemory();
    passkeyLabel.value = '';
  }
}

async function handleRemovePasskey(id: string): Promise<void> {
  applyPersonal(await run(() => postJson<{ personal: PersonalState }>('/api/v1/settings/vault/passkeys/remove/', { id }), 'Passkey removed.'));
}

async function saveGlobal(values: Record<string, string | null>, success: string): Promise<void> {
  if (!Object.keys(values).length) return flash('Nothing to save.', 'error');
  const res = await run(() => postJson<{ global: SettingsOverview['global'] }>('/api/v1/settings/global/', { values }), success);
  if (res?.data?.global && overview.value) {
    overview.value = { ...overview.value, global: res.data.global };
    for (const name of Object.keys(values)) delete globalEdits[name];
  }
}

function handleSaveGlobal(section: GlobalSection): Promise<void> {
  const names = new Set(section.settings.map((s) => s.name));
  const edits = Object.fromEntries(Object.entries(globalEdits).filter(([name]) => names.has(name)));
  return saveGlobal(buildChangeSet(edits, new Set()), `${section.title} saved.`);
}

function handleClearGlobal(name: string): Promise<void> {
  return saveGlobal({ [name]: null }, 'Saved value removed; the environment value or default is used again.');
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
