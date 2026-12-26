import { defineConfig, devices } from '@playwright/test';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
export default defineConfig({
  testDir:'./e2e', workers:1, retries:0, timeout:60000,
  use:{baseURL:'http://127.0.0.1:5173',trace:'retain-on-failure'},
  projects:['chromium','firefox','webkit'].map(browserName=>({name:browserName,use:{browserName,...(browserName==='chromium'&&process.env.CONTEXTODIAN_CHROMIUM_PATH?{launchOptions:{executablePath:process.env.CONTEXTODIAN_CHROMIUM_PATH}}:{})}})),
  webServer:[
    {command:'node src/server.js',cwd:'../backend',url:'http://127.0.0.1:4000/health',
      env:{CONTEXTODIAN_API_KEY:'browser-test-key-0123456789abcdef',DATA_DIR:mkdtempSync(join(tmpdir(),'contextodian-e2e-')),PORT:'4000'},reuseExistingServer:false},
    {command:'npm run dev -- --host 127.0.0.1',url:'http://127.0.0.1:5173',
      env:{API_URL:'http://127.0.0.1:4000'},reuseExistingServer:false}
  ]
});
