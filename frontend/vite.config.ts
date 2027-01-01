import { quasar, transformAssetUrls } from '@quasar/vite-plugin';
import vue from '@vitejs/plugin-vue';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [vue({ template: { transformAssetUrls } }), quasar()],
  build: { sourcemap: false, assetsInlineLimit: 0 },
  server: { proxy: { '/api': process.env.GUARDIAN_API_UPSTREAM ?? 'http://127.0.0.1:8000' } },
  test: { environment: 'jsdom', include: ['tests/**/*.test.ts'], server: { deps: { inline: ['quasar'] } } },
});
