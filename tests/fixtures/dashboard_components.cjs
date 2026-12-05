/* Linux Playwright checks against the shipped dashboard and fixed, read-only API data. */
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);
const { startFixture } = require('./webui_redesign_capture.cjs');

const before = Boolean(process.env.ZSCOPE_UI_BASELINE_STATIC);
const output = process.env.ZSCOPE_UI_CAPTURE_DIR;
const rules = [
  ['cleanup-on-error', '错误分支上的资源释放', 'resource_leak', 'resource_lifecycle', 'CWE-772'],
  ['object-lifetime', '释放后的对象访问', 'use_after_free', 'temporal_memory', 'CWE-416'],
  ['command-input', '命令参数来源检查', 'command_injection', 'string_and_format', 'CWE-78'],
].map(([id, title, defect_class, skill, cwe]) => ({
  id, title, defect_class, skill, cwe, language:'c_cpp', engine:'cpp_clang_cfg',
  summary:'检查目标函数的控制流和资源使用记录。', effective_status:'enabled',
  effective_reason:'enabled_by_default', default_severity:'high', status:'stable',
  revision:'1', required_capabilities:['source_text'], source:'rules/project.yaml',
}));
const extensionRules = [
  {...rules[0], id:'project_cleanup_on_an_alternate_error_path', title:'Release a project resource on the alternate error path', engine:'yaml_pack', effective_status:'disabled'},
  {...rules[1], id:'project_object_lifetime_after_resource_transfer', title:'Check project object lifetime after transferring a resource', engine:'python_provider', effective_status:'unavailable'},
];
const legacy = /^(?:btn|badge|alert|join|tabs?|loading|checkbox|input|textarea|select|table)(?:$|-(?:xs|sm|md|primary|secondary|warning|success|error|ghost|outline|active|info|bordered|boxed|spinner|item)$)/;

async function capture(page, name, width) {
  if (output) await page.screenshot({path:path.join(output, name + '-' + width + '.png'), animations:'disabled'});
}

async function checkPage(page, name, width) {
  const result = await page.evaluate(() => ({
    overflow: document.documentElement.scrollWidth - innerWidth,
    classes: [...new Set([...document.querySelectorAll('[class]')].flatMap(el => [...el.classList]))],
    styles: [...document.styleSheets].map(sheet => sheet.href || ''),
  }));
  assert.ok(result.overflow <= 1, name + '/' + width + ': overflow ' + result.overflow);
  assert.deepEqual(result.classes.filter(c => legacy.test(c)), [], name);
  assert.ok(result.styles.every(url => !url.includes('daisyui')), name);
}

async function run(browser, base, width) {
  const context = await browser.newContext({viewport:{width,height:width === 390 ? 844 : 900},locale:'zh-CN'});
  const page = await context.newPage();
  const errors = [];
  let picker = false;
  let extendedCatalog = false;
  let automaticProjectSelection = false;
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    assert.equal(url.origin, base);
    assert.equal(route.request().method(), 'GET');
    if (picker && url.pathname === '/api/projects') return route.fulfill({json:{enabled:true,projects:[],home:'/demo/order-service'}});
    if (automaticProjectSelection && url.pathname === '/api/projects') return route.fulfill({json:{
      enabled:true, initial_project_id:'fixture-project',
      projects:[{project_id:'fixture-project', name:'order-service', config_path:'/demo/order-service/zscope.yaml', available:true}],
    }});
    if (picker && url.pathname === '/api/projects/browse') return route.fulfill({json:{
      path:'/demo/order-service',parent:'/demo',has_yaml:false,entries:[{name:'src',kind:'directory',path:'/demo/order-service/src'}],
    }});
    if (url.pathname === '/api/user_config/workbook') return route.fulfill({json:{
      sheets:[{name:'resource'}],headers:{resource:['name','description']},rows:{resource:[{name:'order_t',description:'订单对象'}]},
    }});
    if (url.pathname === '/api/schedules') return route.fulfill({json:{schema:'zscope.scan-schedules.v1',schedules:[]}});
    if (url.pathname === '/api/rules') {
      const q = url.searchParams.get('q') || '';
      const engine = url.searchParams.get('engine');
      const catalog = extendedCatalog ? [...rules, ...extensionRules] : rules;
      const found = catalog.filter(rule => (!engine || rule.engine === engine)
        && [rule.id, rule.cwe, rule.title].some(value => value.includes(q)));
      const statuses = ['enabled', 'disabled', 'unavailable'];
      const summary = Object.fromEntries(statuses.map(status => [status, found.filter(rule => rule.effective_status === status).length]));
      return route.fulfill({json:{rules:found,summary:{total:found.length,...summary},
        language:'c_cpp',backend:'unified',facets:{languages:['c_cpp'],engines:[...new Set(catalog.map(rule => rule.engine))],skills:['resource_lifecycle'],statuses}}});
    }
    if (url.pathname === '/api/semantics/entries') return route.fulfill({json:{rows:[],total:0}});
    if (url.pathname === '/api/semantics') return route.fulfill({json:{applicable:true,ready:true,stage:'ready',path:'/demo/order-service/semantics.yaml',counts:{}}});
    return route.continue();
  });
  try {
    await page.goto(base);
    await page.waitForFunction(() => window.Alpine && Alpine.$data(document.body).acceptanceLoaded);
    const navigate = tab => page.evaluate(tab => Alpine.$data(document.body).navigate(tab), tab);
    const tabs = before ? [] : ['overview','prepare','jobs','findings','acceptance','coverage','warnings','semantics','project','config'];
    for (const tab of tabs) {
      if (tab === 'config') {
        // Direct entry also covers the legacy workbook when native project semantics is available.
        await page.evaluate(() => {
          const app = Alpine.$data(document.body);
          app.activeTab = 'config';
          app.loadWorkbookConfig();
        });
        await page.getByRole('button',{name:'资源',exact:true}).waitFor();
      } else await navigate(tab);
      await page.waitForFunction(tab => Alpine.$data(document.body).activeTab === tab, tab);
      if (tab === 'overview') {
        const location = page.getByRole('button',{name:'复制完整路径 /demo/order-service',exact:true});
        await location.waitFor();
        assert.equal(await location.textContent(), '/demo/order-service');
      }
      await checkPage(page, tab, width);
      await capture(page, tab, width);
      if (tab === 'findings') {
        await page.locator('.audit-card').first().click();
        for (const [label, name] of [['技术详情','finding-context'],['复核与处置','finding-review']]) {
          await page.getByRole('button',{name:label,exact:true}).click();
          await checkPage(page, name, width);
          await capture(page, name, width);
        }
      }
    }
    await navigate('rules');
    await page.locator('tr').filter({hasText:rules[0].id}).waitFor();
    await capture(page, 'rules', width);
    if (before) return;
    await checkPage(page, 'rules', width);
    const panel = page.getByRole('dialog',{name:'规则详情'});
    const button = page.getByRole('button',{name:'查看规则 command-input',exact:true});
    await button.focus();
    await button.press('Enter');
    await panel.waitFor();
    assert.match(await panel.innerText(), /命令注入/);
    const source = panel.getByRole('button',{name:'复制完整路径 /demo/order-service/rules/project.yaml'});
    assert.equal(await source.textContent(), 'rules/project.yaml');
    await context.grantPermissions(['clipboard-read','clipboard-write']);
    await source.click();
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), '/demo/order-service/rules/project.yaml');
    if (width < 1280) {
      assert.ok(await panel.evaluate(el => el.matches(':modal')));
      await capture(page, 'rule-detail', width);
      await page.keyboard.press('Escape');
      await panel.waitFor({state:'hidden'});
      assert.ok(await button.evaluate(el => el === document.activeElement));
    } else {
      const tableBox = await page.locator('.ui-rule-table').boundingBox();
      const panelBox = await panel.boundingBox();
      assert.ok(panelBox.x >= tableBox.x + tableBox.width);
    }
    await page.getByRole('textbox',{name:'搜索规则'}).fill('does-not-exist');
    const empty = page.getByText('当前筛选下没有规则。',{exact:true});
    await empty.waitFor();

    extendedCatalog = true;
    let releaseRuleRequest;
    const delayedResponse = new Promise(resolve => { releaseRuleRequest = resolve; });
    await page.route('**/api/rules', async route => {
      await delayedResponse;
      return route.fallback();
    }, {times:1});
    try {
      await page.reload({waitUntil:'domcontentloaded'});
      await page.getByText('正在读取规则…',{exact:true}).waitFor();
      assert.equal(await empty.isVisible(), false);
    } finally { releaseRuleRequest(); }
    await page.locator('.ui-rule-row').last().waitFor();
    const statuses = await page.locator('.ui-rule-row .ui-rule-status').evaluateAll(labels => labels.map(label => {
      const text = document.createRange();
      text.selectNodeContents(label);
      return [label.textContent, text.getClientRects().length];
    }));
    assert.deepEqual(statuses, [['已启用',1],['已启用',1],['已启用',1],['已停用',1],['不可用',1]]);
    assert.ok(await page.locator('.ui-rule-table').evaluate(table => table.scrollWidth <= table.clientWidth + 1));
    const engines = page.getByRole('combobox',{name:'规则引擎'});
    assert.deepEqual(await engines.locator('option').allTextContents(), ['全部引擎','C/C++ 控制流分析','YAML 规则包','Python 规则提供器']);
    for (const [label, rule] of [['YAML 规则包',extensionRules[0]],['Python 规则提供器',extensionRules[1]]]) {
      await engines.selectOption({label});
      await page.waitForFunction(id => {
        const rows = document.querySelectorAll('.ui-rule-row');
        return rows.length === 1 && rows[0].textContent.includes(id);
      }, rule.id);
    }

    if (width === 390) {
      automaticProjectSelection = true;
      await page.goto(base + '/?fixture=redirect#tab=rules');
      await page.waitForURL(base + '/?project=fixture-project#tab=rules');
      await button.waitFor();
    }
    picker = true;
    await page.goto(base + '/?choose=1');
    await page.getByRole('button',{name:'在此目录创建项目配置'}).waitFor();
    await checkPage(page, 'picker', width);
    await capture(page, 'picker', width);
    await page.getByRole('button',{name:'在此目录创建项目配置'}).click();
    const wizardHeading = page.getByRole('heading',{name:'创建项目配置'});
    await wizardHeading.waitFor();
    await wizardHeading.evaluate(heading => heading.closest('section').scrollIntoView({block:'start'}));
    await checkPage(page, 'wizard', width);
    await capture(page, 'wizard', width);
    assert.deepEqual(errors, []);
  } finally { await context.close(); }
}

(async () => {
  if (output) fs.mkdirSync(output,{recursive:true});
  const fixture = await startFixture(process.env.ZSCOPE_UI_BASELINE_STATIC);
  const browser = await chromium.launch({headless:true,executablePath:process.env.ZSCOPE_UI_CHROMIUM});
  try {
    for (const width of [1440,1280,1024,390]) await run(browser,fixture.base,width);
  } finally { await browser.close(); fixture.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
