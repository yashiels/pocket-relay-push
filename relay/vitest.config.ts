import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [cloudflareTest({
    wrangler: { configPath: './wrangler.jsonc' },
    miniflare: { bindings: { BEAT_TOKEN: 'test-beat-token', DISCORD_WEBHOOK: 'https://discord.test/webhook' } },
  })],
  test: { include: ['test/**/*.test.ts'] },
});
