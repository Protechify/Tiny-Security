import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'node:path';

export default defineConfig({
  plugins: [react()],
  base: './',
  root: path.resolve(import.meta.dirname, 'renderer'),
  server: { host: '127.0.0.1', port: 5174, strictPort: true },
  build: { outDir: '../renderer-dist', emptyOutDir: true },
});
