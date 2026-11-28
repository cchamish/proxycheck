<template>
  <section class="setup-gate" aria-labelledby="setup-gate-title">
    <h2 id="setup-gate-title">Proxycheck needs to be set up</h2>
    <template v-if="status.isAdmin">
      <cdx-message type="warning" :inline="false">
        These required environment variables are missing or empty.<br />
        They must be set on the server
        (for example with <code>toolforge envvars create NAME</code>) and the web service restarted.
      </cdx-message>
      <div class="setup-gate__missing">
        <cdx-info-chip v-for="name in status.missing || []" :key="name" status="warning">{{ name }}</cdx-info-chip>
      </div>
      <p>
        Everything else (provider keys, limits, cache and offline database settings) can be changed in
        the Settings tab once these are set.
      </p>
    </template>
    <template v-else>
      <cdx-message type="notice" :inline="false">
        This tool is not fully configured yet, so it cannot be used right now.<br />
        Please contact the project maintainer
        <template v-if="status.maintainerContact">
          at <a :href="`mailto:${status.maintainerContact}`">{{ status.maintainerContact }}</a>
        </template>
        to finish the setup.
      </cdx-message>
    </template>
  </section>
</template>

<script setup lang="ts">
import { CdxInfoChip, CdxMessage } from '@wikimedia/codex';
import type { SetupStatus } from '../utils/settings-api';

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
