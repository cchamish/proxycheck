<template>
  <section class="setup-gate" aria-labelledby="setup-gate-title">
    <h2 id="setup-gate-title">{{ t('setup-title') }}</h2>
    <template v-if="status.isAdmin">
      <cdx-message type="warning" :inline="false">
        {{ t('setup-admin-missing-lead') }}<br />
        {{ t('setup-admin-missing-prefix') }}<code>toolforge envvars create NAME</code>{{ t('setup-admin-missing-suffix') }}
      </cdx-message>
      <div class="setup-gate__missing">
        <cdx-info-chip v-for="name in status.missing || []" :key="name" status="warning">{{ name }}</cdx-info-chip>
      </div>
      <p>{{ t('setup-admin-settings-hint') }}</p>
    </template>
    <template v-else>
      <cdx-message type="notice" :inline="false">
        {{ t('setup-user-notice-lead') }}<br />
        <template v-if="status.maintainerContact">
          {{ t('setup-user-contact-prefix') }}<a :href="`mailto:${status.maintainerContact}`">{{ status.maintainerContact }}</a>{{ t('setup-user-contact-suffix') }}
        </template>
        <template v-else>{{ t('setup-user-contact-generic') }}</template>
      </cdx-message>
    </template>
  </section>
</template>

<script setup lang="ts">
import { CdxInfoChip, CdxMessage } from '@wikimedia/codex';
import { useI18n } from '../utils/i18n';
import type { SetupStatus } from '../utils/settings-api';

const { t } = useI18n();

defineProps<{ status: SetupStatus }>();
</script>

<style scoped>
.setup-gate {
  max-width: 720px;
  margin: 32px auto;
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.setup-gate__missing {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
</style>
