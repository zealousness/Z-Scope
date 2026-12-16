// Download through the dashboard, then exercise the embedded reader from file://.
const assert = require('node:assert/strict');
const {pathToFileURL} = require('node:url');
const {join} = require('node:path');
const {chromium} = require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);

(async () => {
  const root = process.argv[2];
  const browser = await chromium.launch({
    executablePath: process.env.ZSCOPE_UI_CHROMIUM, headless: true
  });
  try {
    const page = await browser.newPage({acceptDownloads: true});
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    if (process.argv[3]) {
      await page.goto(process.argv[3] + '/#tab=findings&view=with_needs_review');
      await page.waitForFunction(count => {
        if (!window.Alpine) return false;
        const state = Alpine.$data(document.body);
        return !state.navigationRestoring && !state.findingsLoading &&
          !state.reportLoading && state.findings?.length === count;
      }, Number(process.argv[4]));
      await page.locator('.ui-report-menu summary').click();
      const ready = page.waitForEvent('download', {timeout: 60000});
      await page.getByRole('button', {name: '离线导出', exact: true}).click();
      const download = await ready;
      assert.equal(download.suggestedFilename(), 'zscope-report.zip');
      await download.saveAs(join(root, 'data.zip'));
      await page.waitForFunction(() => !Alpine.$data(document.body).exportingReport);
      assert.equal(await page.evaluate(() => Alpine.$data(document.body).offlineExportError), '');
      assert.deepEqual(errors, []);
      return;
    }
    await page.goto(pathToFileURL(join(root, 'index.html')).href);
    await page.locator('#files').setInputFiles(join(root, 'data.zip'));
    await page.locator('#editor').waitFor({state: 'visible'});
    const buttons = page.locator('#issue-list button');
    assert.equal(await buttons.count(), 100);
    assert.equal(await page.locator('#page-number').innerText(), '1 / 47');
    await page.locator('#next-page').click();
    assert.equal(await page.locator('#page-number').innerText(), '2 / 47');
    await page.locator('#previous-page').click();
    await page.evaluate(() => { window.firstButton = document.querySelector('#issue-list button'); });
    const note = page.locator('#review-note');
    await note.pressSequentially('temporary review');
    assert.ok(await page.evaluate(() => window.firstButton === document.querySelector('#issue-list button')));
    await buttons.nth(1).click();
    await buttons.first().click();
    assert.equal(await note.inputValue(), 'temporary review');
    await note.fill('');
    const search = page.locator('#search');
    await search.fill('no results');
    await search.fill('row_4600');
    await page.waitForFunction(() => document.querySelectorAll('#issue-list button').length === 1);
    await buttons.first().click();
    assert.match(await page.locator('#report h1').innerText(), /row_4600/);
    await search.fill('');
    await note.fill('单条复核\n内容保留');
    await page.evaluate(() => {
      const original = ZScopeReport.downloadReviews;
      ZScopeReport.downloadReviews = async (...args) => {
        await new Promise(resolve => { window.continueZip = resolve; });
        return original(...args);
      };
    });
    const download = page.waitForEvent('download');
    await page.locator('#download-changes').click();
    await page.waitForFunction(() => window.continueZip);
    await note.fill('打包期间的新草稿');
    await page.evaluate(() => window.continueZip());
    await (await download).saveAs(join(root, 'changes.zip'));
    await page.locator('#files').setInputFiles(join(root, 'changes.zip'));
    await page.waitForFunction(() => document.querySelector('#message').textContent.includes('请先保存或下载'));
    assert.equal(await note.inputValue(), '打包期间的新草稿');

    const payload = await page.evaluate(async () => {
      const documents = await ZScopeReport.readFiles(document.querySelector('#files').files);
      const bad = {path: 'bad.md', content: 'malformed'};
      const submitted = await ZScopeReport.prepareImport([...documents, bad]);
      const duplicates = await ZScopeReport.prepareImport([documents[0], {...documents[0]}]);
      if (duplicates.length !== 2 || submitted.pop().content !== 'malformed') throw Error('lost input');
      const huge = {name: 'huge.md', size: 16 * 1024 * 1024 + 1};
      try { await ZScopeReport.readFiles([huge]); throw Error('oversize document accepted'); }
      catch (error) { if (!error.message.includes('16 MiB')) throw error; }
      return submitted;
    });
    assert.equal(payload.length, 1);
    assert.ok(!payload[0].content.includes('row_4600'));
    assert.deepEqual(errors, []);
    process.stdout.write(JSON.stringify(payload));
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
