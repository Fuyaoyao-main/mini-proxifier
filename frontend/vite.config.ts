import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import fs from 'node:fs';
import path from 'node:path';

const realRoot = fs.realpathSync(__dirname);

export default defineConfig({
  root: realRoot,
  plugins: [react()],
  base: './',
  build: {
    outDir: path.resolve(realRoot, '../internal/ui/dist'),
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    port: 5178,
    proxy: {
      '/api': 'http://127.0.0.1:38991',
    },
  },
});
