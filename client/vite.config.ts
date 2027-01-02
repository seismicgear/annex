import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { nodePolyfills } from 'vite-plugin-node-polyfills'
import path from 'path'
// The source gate/build recipe emits this provider outside the immutable tree.
import { buildPaths } from '../scripts/native-build-environment.mjs'

const generated = buildPaths(process.env.ANNEX_ADMITTED_SOURCE_ROOT || path.resolve(__dirname, '..'))

export default defineConfig({
  plugins: [
    react(),
    nodePolyfills({ include: ['buffer', 'stream', 'util', 'assert', 'process'] }),
  ],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
      '@annex-membership-proof/provider': path.join(generated.membershipProof, 'provider.ts'),
      '@annex-browser-dtls': generated.browserDtls,
      '@annex-browser-media': generated.browserMedia,
      // Generated providers live outside the client tree; bare shim imports injected there must still resolve.
      'vite-plugin-node-polyfills/shims/buffer': path.resolve(__dirname, 'node_modules/vite-plugin-node-polyfills/shims/buffer/dist/index.js'),
      'vite-plugin-node-polyfills/shims/global': path.resolve(__dirname, 'node_modules/vite-plugin-node-polyfills/shims/global/dist/index.js'),
      'vite-plugin-node-polyfills/shims/process': path.resolve(__dirname, 'node_modules/vite-plugin-node-polyfills/shims/process/dist/index.js'),
    },
  },
  server: {
    fs: { allow: [path.resolve(__dirname, '..'), generated.sourceRoot, generated.browserGenerated, generated.membershipProof, generated.browserDtls, generated.browserMedia] },
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:3000',
        changeOrigin: true,
      },
      '/ws': {
        target: 'ws://127.0.0.1:3000',
        ws: true,
      },
      '/events': {
        target: 'http://127.0.0.1:3000',
        changeOrigin: true,
      },
      '/federation': {
        target: 'http://127.0.0.1:3000',
        changeOrigin: true,
      },
      '/uploads': {
        target: 'http://127.0.0.1:3000',
        changeOrigin: true,
      },
    },
  },
  worker: { format: 'es' },
  build: {
    outDir: generated.clientDist,
    emptyOutDir: true,
    sourcemap: false,
  },
})
