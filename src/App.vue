<template>
  <div class="app-layout">
    <header class="app-header">
      <div class="app-header__brand">
        <h1 class="app-title">Proxycheck</h1>
      </div>
      <div class="app-header__actions">
        <template v-if="user.isLoggedIn">
          <span class="app-username">{{ formattedUsername }}</span>
          <cdx-button weight="quiet" @click="handleLogout">
            {{ t('header-logout') }}
          </cdx-button>
        </template>
        <cdx-menu-button
          :selected="locale"
          :menu-items="localeMenuItems"
          weight="quiet"
          :aria-label="t('header-language-aria')"
          :title="t('header-language-aria')"
          @update:selected="handleLocaleSelect"
        >
          <cdx-icon :icon="LANGUAGE_ICON" />
          {{ currentLocaleLabel }}
        </cdx-menu-button>
        <cdx-button
          weight="quiet"
          :aria-label="themeToggleAriaLabel"
          :title="themeToggleAriaLabel"
          @click="handleToggleTheme"
        >
          <cdx-icon :icon="themeToggleIcon" />
        </cdx-button>
      </div>
    </header>

    <main class="app-main">
      <setup-gate v-if="setupStatus && !setupStatus.configured" :status="setupStatus" />
      <div v-else-if="!user.isLoggedIn" class="barrier">
        <cdx-message
          v-if="sessionExpiredMessage"
          type="warning"
          :inline="false"
          class="barrier__message"
        >
          {{ sessionExpiredMessage }}
        </cdx-message>
        <cdx-button
          action="progressive"
          weight="primary"
          size="large"
          @click="handleLogin"
        >
          {{ t('auth-login-button') }}
        </cdx-button>
        <p class="barrier__note">
          {{ t('auth-required-right-prefix') }}
          <code>{{ REQUIRED_USER_RIGHTS[0] }}(-no-preference)</code>
          {{ t('auth-required-right-suffix') }}
        </p>
        <cdx-message type="notice" :inline="false" class="barrier__message">
          <p>{{ t('auth-privacy-notice') }}</p>
          <ul>
            <li>
              <a href="https://foundation.wikimedia.org/wiki/Special:MyLanguage/Policy:Privacy_policy" target="_blank" rel="noopener">{{ t('auth-policy-privacy') }}</a>
            </li>
            <li>
              <a href="https://foundation.wikimedia.org/wiki/Policy:Wikimedia_Foundation_Access_to_Nonpublic_Personal_Data_Policy" target="_blank" rel="noopener">{{ t('auth-policy-nonpublic') }}</a>
            </li>
            <li>
              <a href="https://foundation.wikimedia.org/wiki/Policy:Wikimedia_Access_to_Temporary_Account_IP_Addresses_Policy" target="_blank" rel="noopener">{{ t('auth-policy-temp-ip') }}</a>
            </li>
            <li>
              <a href="https://wikitech.wikimedia.org/wiki/Wikitech:Cloud_Services_Terms_of_use" target="_blank" rel="noopener">{{ t('auth-policy-wmcs') }}</a>
            </li>
          </ul>
        </cdx-message>
      </div>

      <div v-else-if="!user.hasAccess" class="barrier">
        <cdx-message type="error" :inline="false" class="barrier__message">
          {{ t('auth-access-denied-prefix') }} <code>{{ REQUIRED_USER_RIGHTS[0] }}</code> {{ t('auth-access-denied-or') }} <code>{{ REQUIRED_USER_RIGHTS[1] }}</code> {{ t('auth-access-denied-suffix') }}
        </cdx-message>
      </div>

      <div v-else class="tool-content">
        <section v-if="activeTab !== 'status'" class="search-section">
          <form class="search-form" @submit.prevent="handleSearch">
            <cdx-text-input
              v-model="inputIp"
              :placeholder="t('search-placeholder')"
              size="large"
              class="search-form__input"
              :disabled="isActiveSearchBusy"
              :aria-label="t('search-input-aria')"
            />
            <cdx-button
              type="submit"
              action="progressive"
              weight="primary"
              size="large"
              :disabled="isActiveSearchBusy || !inputIp.trim()"
            >
              {{ isActiveSearchBusy ? t('search-button-analysing') : (activeTab === 'rb' ? t('search-button-lookup') : t('search-button-detect')) }}
            </cdx-button>
          </form>

          <cdx-message v-if="validationError" type="error" :inline="true">
            {{ validationError }}
          </cdx-message>

          <div v-if="ipHistory.length > 0" class="history">
            <span class="text-subtle">{{ t('search-recent-queries') }}</span>
            <cdx-button
              v-for="historyIp in ipHistory"
              :key="historyIp"
              weight="quiet"
              size="small"
              @click="queryFromHistory(historyIp)"
            >
              <code>{{ historyIp }}</code>
            </cdx-button>
          </div>
        </section>

        <cdx-tabs v-model:active="activeTab">
          <cdx-tab name="detector" :label="t('tab-detector')">
            <detector-result-view
              v-if="detectionData"
              :detection-data="detectionData"
              :is-loading="isLoading"
              :is-refreshing="Boolean(isRefreshing)"
              :refresh-warning-message="refreshWarningMessage ?? ''"
              :last-refreshed-at="lastRefreshedAt ?? null"
              :now-timestamp-ms="nowTimestampMs"
              :has-global-right="Boolean(user.hasGlobalRight)"
              :authorised-wikis="user.authorisedWikis ?? []"
              @refetch="handleRefetch"
              @open-rangeblock="openRangeblockTab"
            />
          </cdx-tab>

          <cdx-tab name="rb" :label="t('tab-rb-finder')">
            <rangeblock-finder-view
              v-if="activeTab === 'rb'"
              :rangeblock="activeRangeblockData"
              :selected-wiki="selectedRbWiki"
              :is-loading="rbLoading"
              :error-message="rbError"
              @select-wiki="handleSelectRbWiki"
            />
          </cdx-tab>

          <cdx-tab v-if="isAdminUser" name="status" :label="t('header-status')">
            <provider-dashboard-view
              v-if="activeTab === 'status'"
              :active="activeTab === 'status'"
              @unauthorised="handleDashboardUnauthorised"
            />
          </cdx-tab>

          <cdx-tab name="settings" :label="t('header-settings')">
            <settings-page v-if="activeTab === 'settings'" @unauthorised="fetchUserStatus" />
          </cdx-tab>
        </cdx-tabs>
      </div>
    </main>

    <footer class="app-footer">
      <span class="app-footer__meta">
        &copy; 2026 &middot;
        <a href="#" @click.prevent="isAboutOpen = true">{{ t('footer-about') }}</a>
        &middot;
        <a
          v-if="repoBaseUrl"
          :href="`${repoBaseUrl}/tree/${commitHash}`"
          target="_blank"
          rel="noopener noreferrer"
        >
          {{ commitVersionLabel }}
        </a>
        <span v-else>{{ commitVersionLabel }}</span>
        &middot; {{ formatDiagnosticSummary(footerDiagnostic) }}
        <cdx-info-chip v-if="footerDiagnostic.isCached">{{ t('footer-cached') }}</cdx-info-chip>
      </span>
      <div class="app-footer__logos">
        <a
          href="https://wikitech.wikimedia.org/wiki/Portal:Toolforge"
          target="_blank"
          rel="noopener noreferrer"
          :title="t('footer-toolforge-title')"
        >
          <img :src="toolforgeLogo" alt="Toolforge" class="footer-logo" />
        </a>
        <a
          href="https://wikitech.wikimedia.org/wiki/Help:Cloud_Services_introduction"
          target="_blank"
          rel="noopener noreferrer"
          :title="t('footer-wmcs-title')"
        >
          <img :src="activeWmcsLogo" :alt="t('footer-wmcs-title')" class="footer-logo" />
        </a>
      </div>
    </footer>

    <about-note-modal v-model:open="isAboutOpen" />
  </div>
</template>

<script setup lang="ts">
import { reactive, toRefs, ref, computed, watch, onMounted, onUnmounted } from 'vue';
import toolforgeLogo from './assets/Toolforge.svg';
import wmcsLogo from './assets/WMCS.svg';
import wmcsDarkLogo from './assets/WMCS-dark.svg';
import {
  CdxTextInput,
  CdxButton,
  CdxIcon,
  CdxInfoChip,
  CdxMenuButton,
  CdxMessage,
  CdxTab,
  CdxTabs,
  type MenuItemValue,
} from '@wikimedia/codex';
import AboutNoteModal from './components/AboutNoteModal.vue';
import DetectorResultView from './components/DetectorResultView.vue';
import ProviderDashboardView from './components/ProviderDashboardView.vue';
import RangeblockFinderView from './components/RangeblockFinderView.vue';
import SettingsPage from './components/SettingsPage.vue';
import SetupGate from './components/SetupGate.vue';
import {
  REQUIRED_USER_RIGHTS,
  buildDiagnosticMetrics,
  canonicalizeIpAddress,
  createDetectionCoordinator,
  createLoggedOutUserState,
  formatDiagnosticSummary,
  formatUserScopeLabel,
  isAuthorisedAdminUser,
  isValidIpAddress,
  normaliseAuthorisedWikis,
  normalizeUtcCommitTimestamp,
  readCsrfTokenFromDocumentCookie,
  type AppTab,
  type DetectionCoordinatorState,
  type DiagnosticMetrics,
  type RangeblockSummary,
} from './utils/ip-detector-logic';
import { handleLocaleStorageSync, normaliseLocale, useI18n } from './utils/i18n';
import { getJson, type SetupStatus } from './utils/settings-api';

const { locale, currentLocaleLabel, localeMenuItems, t } = useI18n();

type ThemeMode = 'dark' | 'light';

const THEME_STORAGE_KEY = 'proxy_detector_theme';
const HISTORY_STORAGE_KEY = 'proxy_detector_ip_history';
const DARK_THEME_COLOUR = '#101418';
const LIGHT_THEME_COLOUR = '#f6f7f8';

const LANGUAGE_ICON = {
  path: 'M20 18h-1.44a.61.61 0 0 1-.4-.12.81.81 0 0 1-.23-.31L17 15h-5l-1 2.54a.77.77 0 0 1-.22.3.59.59 0 0 1-.4.14H9l4.55-11.47h1.89zm-3.53-4.31L14.89 9.5a11.62 11.62 0 0 1-.39-1.24q-.09.37-.19.69l-.19.56-1.58 4.19zm-6.3-1.58a13.43 13.43 0 0 1-2.91-1.41 11.46 11.46 0 0 0 2.81-5.37H12V4H7.31a4 4 0 0 0-.2-.56C6.87 2.79 6.6 2 6.6 2l-1.47.5s.4.89.6 1.5H0v1.33h2.15A11.23 11.23 0 0 0 5 10.7a17.19 17.19 0 0 1-5 2.1q.56.82.87 1.38a23.28 23.28 0 0 0 5.22-2.51 15.64 15.64 0 0 0 3.56 1.77zM3.63 5.33h4.91a8.11 8.11 0 0 1-2.45 4.45 9.11 9.11 0 0 1-2.46-4.45',
};
const BRIGHT_ICON = {
  path: 'm7.866 15.696-2 3.464-1.732-1 2-3.464zm8 2.464-1.732 1-2-3.464 1.732-1zM10 6a4 4 0 1 1 0 8 4 4 0 0 1 0-8m0 2a2 2 0 1 0 0 4 2 2 0 0 0 0-4m-6 3H0V9h4zm16 0h-4V9h4zM7.866 4.304l-1.732 1-2-3.464 1.732-1zm8-2.464-2 3.464-1.732-1 2-3.464z',
};
const MOON_ICON = {
  path: 'M11.426 2.525c-1.287 2.085-1.379 4.72 0 6.948 1.385 2.239 3.924 3.522 6.575 3.525l.85 1.525a9.27 9.27 0 0 1-3.515 3.285c-4.54 2.445-10.375 1.018-13.037-3.283C-.39 10.18 1.24 4.657 5.814 2.191A10 10 0 0 1 10.577 1zm-2.511.644a8 8 0 0 0-2.153.783C3.137 5.905 1.954 10.166 4 13.472c2.073 3.352 6.726 4.547 10.387 2.575a7.5 7.5 0 0 0 1.687-1.236c-2.562-.496-4.916-1.97-6.35-4.286a8.5 8.5 0 0 1-.81-7.356Z',
};

function handleLocaleSelect(selected: MenuItemValue | MenuItemValue[] | null): void {
  if (typeof selected !== 'string') return;
  const nextLocale = normaliseLocale(selected);
  if (nextLocale) locale.value = nextLocale;
}

function applyTheme(nextTheme: ThemeMode): void {
  if (typeof document === 'undefined') return;
  document.documentElement.dataset.theme = nextTheme;
  document.documentElement.style.colorScheme = nextTheme;
  const themeMeta = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
  if (themeMeta) {
    themeMeta.content = nextTheme === 'dark' ? DARK_THEME_COLOUR : LIGHT_THEME_COLOUR;
  }
}

let initialTheme: ThemeMode = 'dark';
try {
  if (typeof localStorage !== 'undefined' && localStorage.getItem(THEME_STORAGE_KEY) === 'light') {
    initialTheme = 'light';
  }
} catch {
  initialTheme = 'dark';
}
const theme = ref<ThemeMode>(initialTheme);
applyTheme(theme.value);

const themeToggleIcon = computed(() => (theme.value === 'dark' ? BRIGHT_ICON : MOON_ICON));
const themeToggleAriaLabel = computed(() =>
  theme.value === 'dark' ? t('header-theme-to-light') : t('header-theme-to-dark')
);
const activeWmcsLogo = computed(() => (theme.value === 'dark' ? wmcsDarkLogo : wmcsLogo));

function handleToggleTheme(): void {
  const nextTheme: ThemeMode = theme.value === 'dark' ? 'light' : 'dark';
  theme.value = nextTheme;
  try {
    localStorage.setItem(THEME_STORAGE_KEY, nextTheme);
  } catch {
    // Storage quota or private browsing may reject writes.
  }
  applyTheme(nextTheme);
}

function handleThemeStorageSync(event: StorageEvent): void {
  if (event.key !== THEME_STORAGE_KEY) return;
  const syncedTheme: ThemeMode = event.newValue === 'light' ? 'light' : 'dark';
  theme.value = syncedTheme;
  applyTheme(syncedTheme);
}

function loadStoredHistory(): string[] {
  try {
    const stored = localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!stored) return [];
    const parsed: unknown = JSON.parse(stored);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item): item is string => typeof item === 'string' && isValidIpAddress(item))
      .slice(0, 5);
  } catch {
    return [];
  }
}

function saveStoredHistory(history: string[]): void {
  try {
    localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history));
  } catch {
    // Storage quota or private browsing may reject writes.
  }
}

const uiState = reactive<DetectionCoordinatorState>({
  isLoading: false,
  isStreaming: false,
  isRefreshing: false,
  validationError: '',
  sessionExpiredMessage: '',
  refreshWarningMessage: '',
  lastRefreshedAt: null,
  detectionData: null,
  diagnostic: null,
  user: createLoggedOutUserState(),
  ipHistory: loadStoredHistory(),
});

const {
  user,
  isLoading,
  isRefreshing,
  validationError,
  sessionExpiredMessage,
  refreshWarningMessage,
  lastRefreshedAt,
  ipHistory,
  detectionData,
  diagnostic,
} = toRefs(uiState);

const activeTab = ref<AppTab>('detector');
const selectedRbWiki = ref<string | null>(null);
const rbData = ref<RangeblockSummary | null>(null);
const rbLoading = ref(false);
const rbError = ref('');
let rbAbortController: AbortController | null = null;
let rbRequestSeq = 0;

const isAboutOpen = ref(false);
const setupStatus = ref<SetupStatus | null>(null);

async function fetchSetupStatus(): Promise<void> {
  const res = await getJson<SetupStatus>('/api/v1/setup-status/');
  setupStatus.value = res.ok && res.data ? res.data : null;
}
const inputIp = ref('');
const nowTimestampMs = ref(Date.now());
const isAdminUser = computed(() => isAuthorisedAdminUser(user.value));
const formattedUsername = computed(() => formatUserScopeLabel(user.value));

const commitHash = typeof __COMMIT_HASH__ !== 'undefined' ? __COMMIT_HASH__ : 'dev';
const commitTimestamp = typeof __COMMIT_TIMESTAMP__ !== 'undefined' ? __COMMIT_TIMESTAMP__ : '';
const normalisedCommitTimestamp = normalizeUtcCommitTimestamp(commitTimestamp);
const commitVersionLabel = normalisedCommitTimestamp
  ? `(r.${commitHash.trim() || 'dev'} @ ${normalisedCommitTimestamp})`
  : `(r.${commitHash.trim() || 'dev'})`;

const configuredRepo = String(import.meta.env.VITE_GITHUB_REPO ?? '').trim();
const repoBaseUrl = !configuredRepo
  ? ''
  : configuredRepo.startsWith('http')
    ? configuredRepo.replace(/\/$/, '')
    : `https://github.com/${configuredRepo}`;

let initialLoadDuration = 0;
try {
  const navEntry = performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming | undefined;
  if (navEntry && Number.isFinite(navEntry.responseEnd) && navEntry.responseEnd > 0) {
    const start = Number.isFinite(navEntry.startTime) ? navEntry.startTime : 0;
    const secs = (navEntry.responseEnd - start) / 1000;
    if (Number.isFinite(secs) && secs >= 0) initialLoadDuration = Number(secs.toFixed(3));
  }
} catch {
  initialLoadDuration = 0;
}

const initialDiagnostic = ref<DiagnosticMetrics>({
  duration: initialLoadDuration,
  memory: null,
  isCached: false,
});
const footerDiagnostic = computed<DiagnosticMetrics>(() => diagnostic.value ?? initialDiagnostic.value);

function syncBrowserUrlState(
  ip: string | null,
  tab: AppTab = activeTab.value,
  wiki: string | null = selectedRbWiki.value
): void {
  if (typeof window === 'undefined' || !window.history?.replaceState) return;
  const basePath = window.location.pathname.startsWith('/') ? window.location.pathname : '/';
  const params = new URLSearchParams(window.location.search || '');
  const canonical = ip ? canonicalizeIpAddress(ip) : null;
  if (canonical) params.set('ip', canonical);
  else params.delete('ip');

  if (tab === 'rb') {
    params.set('tab', 'rb');
    if (wiki && /^[a-z0-9_]{2,64}$/.test(wiki)) params.set('wiki', wiki);
    else params.delete('wiki');
  } else if (tab === 'status' || tab === 'settings') {
    params.set('tab', tab);
    params.delete('wiki');
  } else {
    params.delete('tab');
    params.delete('wiki');
  }

  const queryString = params.toString();
  const nextUrl = queryString ? `${basePath}?${queryString}` : basePath;
  if (nextUrl !== `${window.location.pathname}${window.location.search}`) {
    window.history.replaceState(window.history.state, '', nextUrl);
  }
}

const coordinator = createDetectionCoordinator((url, init) => fetch(url, init), undefined, {
  state: uiState,
  onHistoryUpdated: saveStoredHistory,
  onDetectionSuccess: (resolvedIp) => syncBrowserUrlState(resolvedIp, activeTab.value, selectedRbWiki.value),
});

const activeRangeblockData = computed<RangeblockSummary | null>(() => {
  const currentInputCanonical = canonicalizeIpAddress(inputIp.value);
  if (rbData.value && (!currentInputCanonical || rbData.value.ip === currentInputCanonical)) {
    return rbData.value;
  }
  const detectRb = detectionData.value?.rangeblock ?? null;
  if (detectRb && (!currentInputCanonical || detectRb.ip === currentInputCanonical)) {
    return detectRb;
  }
  return rbData.value ?? detectRb;
});

const isActiveSearchBusy = computed(() => (activeTab.value === 'rb' ? rbLoading.value : isLoading.value));

function cancelPendingRangeblock(): void {
  rbRequestSeq += 1;
  rbAbortController?.abort();
  rbAbortController = null;
  rbLoading.value = false;
}

async function executeRangeblockLookup(ipToQuery: string, wikiOverride?: string | null): Promise<void> {
  validationError.value = '';
  rbError.value = '';
  const canonical = canonicalizeIpAddress(ipToQuery.trim());
  if (!canonical) {
    validationError.value = t('error-invalid-ip');
    return;
  }

  cancelPendingRangeblock();
  const seq = ++rbRequestSeq;
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  rbAbortController = controller;
  rbLoading.value = true;
  if (wikiOverride !== undefined) selectedRbWiki.value = wikiOverride;

  try {
    const params = new URLSearchParams({ ip: canonical });
    if (selectedRbWiki.value) params.set('wiki', selectedRbWiki.value);
    const res = await fetch(
      `/api/v1/rangeblock?${params.toString()}`,
      controller ? { signal: controller.signal } : undefined
    );
    if (seq !== rbRequestSeq) return;
    if (res.status === 401) {
      user.value = createLoggedOutUserState();
      sessionExpiredMessage.value = t('error-session-expired');
      return;
    }
    const payload = (await res.json().catch(() => ({}))) as RangeblockSummary & {
      message?: string;
      error?: string;
      durationSeconds?: number | null;
      memoryMb?: number | null;
      isCached?: boolean | null;
    };
    if (!res.ok) {
      throw new Error(payload.message || payload.error || t('error-server-http', { status: res.status }));
    }
    rbData.value = payload;
    diagnostic.value = buildDiagnosticMetrics(payload);
    syncBrowserUrlState(payload.ip || canonical, 'rb', selectedRbWiki.value);
  } catch (err: unknown) {
    if (seq !== rbRequestSeq || (err instanceof Error && err.name === 'AbortError')) return;
    rbError.value =
      (err instanceof Error && err.message) || t('error-rangeblock-unavailable');
  } finally {
    if (seq === rbRequestSeq) {
      rbLoading.value = false;
      rbAbortController = null;
    }
  }
}

watch(activeTab, (nextTab) => {
  if (nextTab === 'status' && !isAdminUser.value) {
    activeTab.value = 'detector';
    return;
  }
  const currentIp = canonicalizeIpAddress(inputIp.value) ?? detectionData.value?.ip ?? rbData.value?.ip ?? null;
  syncBrowserUrlState(currentIp, nextTab, selectedRbWiki.value);
  if (
    nextTab === 'rb' &&
    currentIp &&
    user.value.isLoggedIn &&
    user.value.hasAccess &&
    !activeRangeblockData.value
  ) {
    void executeRangeblockLookup(currentIp);
  }
});

watch(isAdminUser, (allowed) => {
  if (!allowed && activeTab.value === 'status') {
    activeTab.value = 'detector';
  }
});

watch(detectionData, () => {
  nowTimestampMs.value = Date.now();
});

function openRangeblockTab(wiki: string | null): void {
  selectedRbWiki.value = wiki;
  const currentIp = canonicalizeIpAddress(inputIp.value) ?? detectionData.value?.ip ?? rbData.value?.ip ?? null;
  if (detectionData.value?.rangeblock && (!currentIp || detectionData.value.rangeblock.ip === currentIp)) {
    rbData.value = detectionData.value.rangeblock;
    rbError.value = '';
  }
  activeTab.value = 'rb';
}

function handleSelectRbWiki(wiki: string | null): void {
  selectedRbWiki.value = wiki;
  const currentIp = canonicalizeIpAddress(inputIp.value) ?? rbData.value?.ip ?? detectionData.value?.ip ?? null;
  syncBrowserUrlState(currentIp, 'rb', wiki);
}

async function executeDetection(ipToQuery: string): Promise<void> {
  rbData.value = null;
  rbError.value = '';
  await coordinator.executeDetection(ipToQuery);
}

async function handleRefetch(): Promise<void> {
  await coordinator.refreshDetection();
  nowTimestampMs.value = Date.now();
}

function handleSearch(): void {
  if (!inputIp.value) return;
  if (activeTab.value === 'rb') void executeRangeblockLookup(inputIp.value);
  else void executeDetection(inputIp.value);
}

function queryFromHistory(ip: string): void {
  inputIp.value = ip;
  if (activeTab.value === 'rb') void executeRangeblockLookup(ip);
  else void executeDetection(ip);
}

function elapsedSecondsSince(startMs: number): number {
  if (typeof performance === 'undefined' || !Number.isFinite(startMs)) return 0;
  const diff = performance.now() - startMs;
  return Number.isFinite(diff) && diff >= 0 ? Number((diff / 1000).toFixed(3)) : 0;
}

async function fetchUserStatus(): Promise<void> {
  const requestStart = typeof performance !== 'undefined' ? performance.now() : 0;
  try {
    const res = await fetch('/api/v1/auth/user/');
    const fallbackDuration = elapsedSecondsSince(requestStart);
    if (res.ok) {
      const data = await res.json();
      user.value = {
        isLoggedIn: Boolean(data?.isLoggedIn),
        username: String(data?.username || ''),
        role: String(data?.role || ''),
        hasAccess: Boolean(data?.hasAccess),
        isAdmin: typeof data?.isAdmin === 'boolean' ? data.isAdmin : undefined,
        localGroups: Array.isArray(data?.localGroups) ? data.localGroups : [],
        globalGroups: Array.isArray(data?.globalGroups) ? data.globalGroups : [],
        hasGlobalRight: Boolean(data?.hasGlobalRight),
        homeWiki: typeof data?.homeWiki === 'string' && data.homeWiki.trim() ? data.homeWiki.trim().toLowerCase() : null,
        authorisedWikis: normaliseAuthorisedWikis(data?.authorisedWikis),
      };
      initialDiagnostic.value = buildDiagnosticMetrics(
        { durationSeconds: data?.durationSeconds, memoryMb: data?.memoryMb, isCached: false },
        fallbackDuration
      );
    } else {
      initialDiagnostic.value = buildDiagnosticMetrics(null, fallbackDuration);
    }
  } catch (err) {
    initialDiagnostic.value = buildDiagnosticMetrics(null, elapsedSecondsSince(requestStart));
    console.warn('Authentication status query failed:', err);
  }
}

function handleLogin(): void {
  const params = new URLSearchParams(window.location.search || '');
  const targetIp =
    canonicalizeIpAddress((params.get('ip') || '').trim()) ?? canonicalizeIpAddress(inputIp.value);
  window.location.href = targetIp
    ? `/api/v1/auth/login/?ip=${encodeURIComponent(targetIp)}`
    : '/api/v1/auth/login/';
}

async function handleLogout(): Promise<void> {
  const requestStart = typeof performance !== 'undefined' ? performance.now() : 0;
  try {
    const csrfToken = readCsrfTokenFromDocumentCookie();
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (csrfToken) headers['X-CSRFToken'] = csrfToken;

    const res = await fetch('/api/v1/auth/logout/', {
      method: 'POST',
      credentials: 'same-origin',
      headers,
    });
    const fallbackDuration = elapsedSecondsSince(requestStart);
    if (!res.ok) {
      console.error('Logout failed with HTTP status:', res.status);
      return;
    }
    const data = await res.json().catch(() => null);
    coordinator.cancelPending();
    cancelPendingRangeblock();
    user.value = createLoggedOutUserState();
    inputIp.value = '';
    detectionData.value = null;
    rbData.value = null;
    rbError.value = '';
    selectedRbWiki.value = null;
    activeTab.value = 'detector';
    diagnostic.value = null;
    syncBrowserUrlState(null, 'detector', null);
    initialDiagnostic.value = buildDiagnosticMetrics(
      data ? { durationSeconds: data?.durationSeconds, memoryMb: data?.memoryMb, isCached: false } : null,
      fallbackDuration
    );
  } catch (err) {
    console.error('Logout error:', err);
  }
}

function handleDashboardUnauthorised(): void {
  activeTab.value = 'detector';
  void fetchUserStatus();
}

let relativeTimeTimer: ReturnType<typeof setInterval> | null = null;

onMounted(async () => {
  window.addEventListener('storage', handleThemeStorageSync);
  window.addEventListener('storage', handleLocaleStorageSync);
  relativeTimeTimer = setInterval(() => {
    nowTimestampMs.value = Date.now();
  }, 30_000);

  const params = new URLSearchParams(window.location.search || '');
  const initialIp = (params.get('ip') || '').trim();
  const rawTab = (params.get('tab') || '').trim().toLowerCase();
  const rawWiki = (params.get('wiki') || '').trim().toLowerCase();
  const initialTab: AppTab =
    rawTab === 'status' || rawTab === 'settings' ? rawTab : rawTab === 'rb' || rawTab === 'rangeblock' ? 'rb' : 'detector';
  const initialWiki = /^[a-z0-9_]{2,64}$/.test(rawWiki) ? rawWiki : null;

  selectedRbWiki.value = initialWiki;
  if (initialIp) inputIp.value = initialIp;

  await Promise.all([fetchSetupStatus(), fetchUserStatus()]);
  if (initialTab === 'status' && !isAdminUser.value) {
    activeTab.value = 'detector';
    syncBrowserUrlState(initialIp || null, 'detector', null);
  } else {
    activeTab.value = initialTab;
  }

  if (initialIp && user.value.isLoggedIn && user.value.hasAccess) {
    if (activeTab.value === 'rb') void executeRangeblockLookup(initialIp, initialWiki);
    else if (activeTab.value === 'detector') void executeDetection(initialIp);
  }
});

onUnmounted(() => {
  window.removeEventListener('storage', handleThemeStorageSync);
  window.removeEventListener('storage', handleLocaleStorageSync);
  coordinator.cancelPending();
  cancelPendingRangeblock();
  if (relativeTimeTimer !== null) {
    clearInterval(relativeTimeTimer);
    relativeTimeTimer = null;
  }
});
</script>
