const { chromium } = require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);
const assert = require('node:assert/strict');

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.ZSCOPE_UI_CHROMIUM });
  const page = await browser.newPage({ viewport: { width: 1360, height: 1050 } });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.setDefaultTimeout(15000);
  try {
    await page.goto(process.argv[2], { waitUntil: 'networkidle' });
    const catalog = page.locator('.sem-catalogue');

    const waitBrowse = async (click, term) => {
      const done = page.waitForResponse(
        (r) => r.url().includes('/api/semantics/entries?') && r.url().includes(term) && r.ok()
      );
      await click();
      await done;
      await catalog.getByText('正在读取资源目录…').waitFor({ state: 'hidden' });
    };

    // Switch to 全部接口 and check directory contract stats
    await waitBrowse(
      () => catalog.getByRole('button', { name: '全部接口' }).click(),
      'state=interfaces'
    );
    await catalog.getByText(/接口目录契约支持：/).waitFor();

    // Filter to locks -> find my_mtx_lock ↔ my_mtx_unlock -> promote to formal contract
    await waitBrowse(
      () => catalog.getByLabel('接口类别').selectOption('locks'),
      'category=locks'
    );
    const lockCard = catalog.locator('.sem-resource').filter({ hasText: 'my_mtx' }).first();
    await lockCard.locator('summary').first().click();
    const lockRel = lockCard.locator('.sem-doc-relation').filter({ hasText: 'my_mtx_lock' }).first();
    await lockRel.getByText(/可执行角色：lock \/ unlock/).waitFor();

    const promoteDone = page.waitForResponse(
      (r) => r.url().includes('/api/semantics/recommendations/promote') && r.ok()
    );
    const refreshAfterPromote = page.waitForResponse(
      (r) => r.url().includes('/api/semantics/entries?') && r.url().includes('category=locks') && r.ok()
    );
    await lockRel.getByRole('button', { name: '转为正式契约' }).click();
    await promoteDone;
    await refreshAfterPromote;

    // Re-open if collapsed or check promoted state
    const lockCardAfter = catalog.locator('.sem-resource').filter({ hasText: 'my_mtx' }).first();
    await lockCardAfter.locator('.sem-resource-state').filter({ hasText: /已转.*契约/ }).waitFor();
    if (!(await lockCardAfter.evaluate((el) => el.open))) {
      await lockCardAfter.locator('summary').first().click();
    }
    const lockRelAfter = lockCardAfter.locator('.sem-doc-relation').filter({ hasText: 'my_mtx_lock' }).first();
    await lockRelAfter.getByRole('button', { name: '撤销正式契约' }).waitFor();

    // Filter to sync -> check 1-param semaphore is honestly catalog_only with disabled promote button
    await waitBrowse(
      () => catalog.getByLabel('接口类别').selectOption('sync'),
      'category=sync'
    );
    const syncCard = catalog.locator('.sem-resource').filter({ hasText: 'my_sem' }).first();
    await syncCard.locator('summary').first().click();
    const syncRel = syncCard.locator('.sem-doc-relation').filter({ hasText: 'my_sem_wait' }).first();
    await syncRel.getByText(/\[阻塞/).first().waitFor();
    assert.equal(await syncRel.getByRole('button', { name: '转为正式契约' }).isDisabled(), true);

    // Return to locks and demote back cleanly
    await waitBrowse(
      () => catalog.getByLabel('接口类别').selectOption('locks'),
      'category=locks'
    );
    const lockCardDemote = catalog.locator('.sem-resource').filter({ hasText: 'my_mtx' }).first();
    await lockCardDemote.locator('summary').first().click();
    const lockRelDemote = lockCardDemote.locator('.sem-doc-relation').filter({ hasText: 'my_mtx_lock' }).first();
    const demoteDone = page.waitForResponse(
      (r) => r.url().includes('/api/semantics/recommendations/promote') && r.ok()
    );
    const refreshAfterDemote = page.waitForResponse(
      (r) => r.url().includes('/api/semantics/entries?') && r.url().includes('category=locks') && r.ok()
    );
    await lockRelDemote.getByRole('button', { name: '撤销正式契约' }).click();
    await demoteDone;
    await refreshAfterDemote;

    // 390px mobile zero-horizontal-overflow check
    await page.setViewportSize({ width: 390, height: 844 });
    const mobileCard = catalog.locator('.sem-resource').filter({ hasText: 'my_mtx' }).first();
    if (!(await mobileCard.evaluate((el) => el.open))) {
      await mobileCard.locator('summary').first().click();
    }
    assert.equal(
      await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1),
      true
    );
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
