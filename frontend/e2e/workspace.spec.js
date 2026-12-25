import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
test('real API workspace, signed proof, keyboard navigation and automated WCAG checks',async({page})=>{
  await page.goto('/');
  await page.keyboard.press('Tab');
  await expect(page.getByRole('link',{name:'Skip to workspace'})).toBeFocused();
  await page.getByLabel('Workspace API key').fill('browser-test-key-0123456789abcdef');
  await page.getByRole('button',{name:'Vault',exact:true}).click();
  await page.getByLabel('Name',{exact:true}).fill('E2E retry runbook');
  await page.getByLabel('Source text').fill(Array(120).fill('Retry transient failures using exponential backoff.').join('\n'));
  await page.getByRole('button',{name:'Save source'}).click();
  await expect(page.getByRole('status')).toHaveText('Request completed.');
  await page.getByRole('button',{name:'Proof Gate',exact:true}).click();
  await page.getByLabel('Task',{exact:true}).fill('Retry transient failures');
  await page.getByRole('button',{name:'Sign, admit and verify'}).click();
  await expect(page.getByRole('heading',{name:'Lifecycle: VERIFIED — Integrity verified'})).toBeVisible();
  const tags=['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa'];
  for(const tab of ['Engineer','Proof Gate','Vault','Agents','Factory','Marketplace','History','Usage','Local AI']){
    await page.getByRole('button',{name:tab,exact:true}).click();
    await expect(page.getByRole('heading',{name:tab,exact:true})).toBeVisible();
    const {violations}=await new AxeBuilder({page}).withTags(tags).analyze();
    expect(violations.map(v=>({id:v.id,nodes:v.nodes.map(n=>n.target)})),tab).toEqual([]);
  }
  await page.setViewportSize({width:320,height:720});
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
});
