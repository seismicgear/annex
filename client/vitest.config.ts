import { defineConfig, mergeConfig } from 'vitest/config'
import viteConfig from './vite.config'

import path from 'path'

export default mergeConfig(viteConfig, defineConfig({
  resolve: { alias: [
    // Route the native provider to the vitest-only shim (see src/test-native-http.ts).
    { find: /^(\.\/native-http|@\/api\/native-http)$/, replacement: path.resolve(__dirname, 'src/test-native-http.ts') },
  ] },
  test: {
    environment: 'jsdom',
    // Node's optional file-backed storage must not shadow jsdom Storage.
    execArgv: ['--no-experimental-webstorage'],
    globals: true,
    setupFiles: ['./src/test-setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
  },
}))
