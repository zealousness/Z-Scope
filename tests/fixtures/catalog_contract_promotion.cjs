const {chromium} = require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);
const assert = require('node:assert/strict');

(async () => {
  const browser = await chromium.launch({executablePath: process.env.ZSCOPE_UI_CHROMIUM});
  const page = await browser.newPage({viewport: {width: 1280, height: 900}});
  const errors = [];
  page.on('pageerror', e => { errors.push(e.message); console.error(e.message); });
  const button = (root, name) => root.getByRole('button', {name, exact: true});
  page.setDefaultTimeout(9000);
  try {
    await page.goto(process.argv[2], {waitUntil: 'networkidle'});
    const catalog = page.locator('.sem-catalogue');
    await button(catalog, '推荐配对').click();
    await catalog.getByText(/契约支持统计：.*部分可执行 1.*仅目录 1.*已转正式契约 0/).waitFor();

    const cards = catalog.locator('.sem-resource');
    assert.equal(await cards.count(), 2);

    // Card 0: promotable PoolBorrow <-> PoolReturn
    const poolCard = cards.nth(0);
    await poolCard.locator('summary').first().click();
    await poolCard.getByText(/调用参数指定的池\/上下文\/表（获取 arg\[0\] \/ 释放 arg\[0\]，要求同一实例）/).waitFor();
    await poolCard.getByText(/\[受限 · 整对协议\] 不建模池容量、槽位代数复用与并发锁/).waitFor();
    await poolCard.getByText('按接口查看支持能力与缺失项').click();
    await poolCard.getByText(/获取接口：PoolBorrow/).waitFor();
    await poolCard.getByText(/释放接口：PoolReturn/).waitFor();
    assert.equal(await button(poolCard, '转为正式契约').isDisabled(), false);

    // Card 1: non-promotable ArenaAlloc -> ArenaReset
    const arenaCard = cards.nth(1);
    await arenaCard.locator('summary').first().click();
    await arenaCard.getByText(/\[阻塞 · 释放接口\] 缺少整池\/Arena 批量回收静态消费器/).waitFor();
    assert.equal(await button(arenaCard, '转为正式契约').isDisabled(), true);

    // Edit structured protocol_spec on Pool pair and save to directory first
    await button(poolCard, '编辑后登记').click();
    const sameInstance = poolCard.getByLabel('要求归还到同一归属实例');
    assert.equal(await sameInstance.isChecked(), true);
    await poolCard.getByLabel('备注', {exact: true}).fill('同池借出与归还已核对');
    await button(poolCard, '保存到目录').click();
    await poolCard.getByText('已登记到接口目录，扫描契约未变。').waitFor();

    // Promote Pool pair to executable contract
    await button(poolCard, '转为正式契约').click();
    await poolCard.getByText('已转为正式可执行契约，写入 zscope.semantics.yaml。').waitFor();
    await poolCard.locator('summary').first().getByText('已转正式契约').waitFor();
    await catalog.getByText(/契约支持统计：.*已转正式契约 1/).waitFor();
    assert.equal(await button(poolCard, '撤销正式契约').isVisible(), true);

    // Mobile layout check (no horizontal overflow)
    await page.setViewportSize({width: 390, height: 844});
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1));

    // Demote Pool pair cleanly back to catalog_only
    await page.setViewportSize({width: 1280, height: 900});
    await button(poolCard, '撤销正式契约').click();
    await poolCard.getByText('已撤销正式契约，保留目录登记。').waitFor();
    await catalog.getByText(/契约支持统计：.*已转正式契约 0/).waitFor();

    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
})().catch(e => { console.error(e); process.exitCode = 1; });
