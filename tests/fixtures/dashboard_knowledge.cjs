const assert = require('node:assert/strict');
const {chromium} = require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);

(async () => {
  const browser = await chromium.launch({executablePath:process.env.ZSCOPE_UI_CHROMIUM, headless:true});
  try {
    const page = await browser.newPage({locale:'zh-CN', viewport:{width:1360,height:900}});
    page.setDefaultTimeout(12000);
    const errors = [], foreign = [];
    page.on('pageerror', error => errors.push(error.message));
    const url = new URL(process.argv[2]);
    await page.route('**/*', route => {
      if (new URL(route.request().url()).origin !== url.origin) { foreign.push(route.request().url()); return route.abort(); }
      return route.continue();
    });
    await page.goto(url.href);
    const nav = page.getByRole('navigation',{name:'主导航'});
    await nav.getByRole('button',{name:'项目知识库'}).click();
    await page.locator('[x-ref="wikiUpload"]').setInputFiles({name:'handbook.txt',mimeType:'text/plain',
      buffer:Buffer.from('Quartz service controls the deployment window.')});
    await page.getByRole('row').filter({hasText:'handbook.txt'}).getByRole('button',{name:'预览'}).click();
    await page.getByRole('dialog',{name:'归一化 Markdown 预览'}).getByText(/Quartz service/).waitFor();
    await page.getByRole('button',{name:'关闭预览'}).click();
    await page.getByRole('button',{name:'增量重编',exact:true}).click();
    await page.locator('.knowledge-status').getByText('编译完成').waitFor();
    await page.getByRole('textbox',{name:'检索词'}).fill('Quartz');
    await page.getByRole('button',{name:'检索',exact:true}).click();
    await page.locator('.wiki-hit').filter({hasText:'Quartz'}).first().waitFor();
    await nav.getByRole('button',{name:/误报记忆/}).click();
    await page.getByRole('heading',{name:'同点基线台账'}).waitFor();
    const pattern = page.locator('article.memory-record').filter({hasText:'shared_buffer is limited by the caller'});
    await pattern.getByText('已失效',{exact:true}).waitFor();
    await pattern.getByRole('button',{name:'启用',exact:true}).click();
    await pattern.getByText('已启用',{exact:true}).waitFor();
    await page.getByRole('button',{name:'转为 Wiki 约束文档',exact:true}).click();
    await page.getByRole('button',{name:'已写入托管文档',exact:true}).waitFor();
    await page.getByRole('button',{name:'查看来源文档',exact:true}).click();
    await page.getByRole('dialog',{name:'归一化 Markdown 预览'}).getByText(/promoted_from_review_memory:/).waitFor();
    await page.getByRole('button',{name:'关闭预览'}).click();
    await nav.getByRole('button',{name:/误报记忆/}).click();
    await page.getByRole('button',{name:'创建待审原语',exact:true}).click();
    await page.getByRole('button',{name:'已提交原语审阅',exact:true}).waitFor();
    await page.getByRole('button',{name:'查看原语条目',exact:true}).click();
    await page.getByRole('heading',{name:'f',exact:true}).waitFor();
    await page.locator('.sem-detail .ui-tag.is-pending').first().waitFor();
    await nav.getByRole('button',{name:'问题工作台'}).click();
    await page.getByRole('button',{name:'已抑制误报 (1)'}).click();
    await page.getByRole('button',{name:'一键恢复 / 推翻'}).click();
    await page.getByRole('button',{name:'已抑制误报 (0)'}).waitFor();
    await page.getByRole('button',{name:'含需复核',exact:true}).click();
    await page.getByText(/代码漂移后重新打开 · 原检查条件/).waitFor();
    await page.getByText('引用的 Wiki 章节',{exact:true}).click();
    await page.getByText('clock.pdf · Timing · 第 3 页',{exact:true}).waitFor();
    await page.getByRole('button',{name:'复核与处置',exact:true}).click();
    await page.getByLabel('验证状态',{exact:true}).selectOption('rejected');
    await page.getByRole('textbox',{name:'人工反驳 / 复核说明'}).fill('误报');
    await page.getByText(/仍可保存，仅抑制本条/).waitFor();
    await page.getByRole('button',{name:'AI 整理理由'}).waitFor();
    await nav.getByRole('button',{name:'项目设置'}).click();
    await page.getByLabel('视觉模型',{exact:true}).waitFor();
    await page.getByText('模型 profile：default',{exact:true}).click();
    await page.getByText('高级模型参数',{exact:true}).click();
    const profile = page.locator('label').filter({has:page.locator('[title="supports_vision"]')}).locator('select');
    await profile.selectOption('true');
    await page.getByLabel('视觉模型',{exact:true}).selectOption('default');
    await page.getByLabel('每份文档最多转写页数').fill('7');
    await page.getByLabel(/^误报记忆模式/).selectOption('off');
    const save = page.getByRole('button',{name:'保存项目配置',exact:true});
    const [wikiBadges, memoryOverview] = await Promise.all([
      page.waitForResponse(res => new URL(res.url()).pathname === '/api/wiki/badges'),
      page.waitForResponse(res => new URL(res.url()).pathname === '/api/review_memory/overview'),
      save.click(),
    ]);
    assert.equal(wikiBadges.status(),200);
    assert.equal(memoryOverview.status(),200);
    assert.equal((await memoryOverview.json()).mode,'off');
    await page.waitForFunction(() => window.Alpine.$data(document.querySelector('[x-data]')).configDirty === false);
    const cfg = await page.evaluate(async () => (await (await fetch('/api/config/structured')).json()).config);
    assert.equal(cfg.project.wiki.vision_llm_ref,'default');
    assert.equal(cfg.project.wiki.vision_max_pages_per_doc,7);
    assert.equal(cfg.llms.default.supports_vision,true);
    assert.deepEqual(foreign, []);
    assert.deepEqual(errors, []);
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
