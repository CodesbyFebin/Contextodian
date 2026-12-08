import { defineConfig } from 'vite';
export default defineConfig({
  esbuild: { jsx: 'automatic' },
  server: { host: '0.0.0.0', port: 5173, proxy: { '/v1': { target: process.env.API_URL || 'http://localhost:4000' }, '/v2': { target: process.env.API_URL || 'http://localhost:4000' } } }
});
