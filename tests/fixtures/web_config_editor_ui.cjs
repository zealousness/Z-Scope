const assert = require('node:assert/strict');
const {chromium} = require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);
const [url, scenario] = process.argv.slice(2);

(async () => {
  const browser = await chromium.launch({
    executablePath: process.env.ZSCOPE_UI_CHROMIUM,
    args: ['--host-resolver-rules=MAP dashboard.test 127.0.0.1', '--no-proxy-server'],
  });
  try {
    const page = await browser.newPage({locale:'zh-CN', viewport:{width:1440,height:1100}});
    page.setDefaultTimeout(12000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    const nav = name => page.getByRole('navigation',{name:'主导航'}).getByRole('button',{name}).click();
    const field = name => page.getByLabel(name,{exact:true});
    const button = name => page.getByRole('button',{name,exact:true});
    const saved = () => page.evaluate(async () => (await (await fetch('/api/config/structured')).json()).config);
    async function submit(path, action, expected = 200) {
      const pending = page.waitForResponse(r => r.url().endsWith(path) && r.request().method() === 'POST');
      await action();
      const response = await pending;
      assert.equal(response.status(),expected,await response.text());
      await page.waitForFunction(() => !Alpine.$data(document.body).configSaving);
      return response;
    }
    const save = () => submit('/api/config/structured', () => button('保存项目配置').click());
    await page.goto(url);
    await nav('项目设置');
    await page.locator('#wb-v3-editor').waitFor();
    const original = await saved();
    const preset = field('扫描预设');
    if (scenario === 'ids') {
      const local = new URL(url).hostname === '127.0.0.1';
      assert.deepEqual(await page.evaluate(() => [isSecureContext, typeof crypto.randomUUID]),
        [local, local ? 'function' : 'undefined']);
      await field('目标 1 标识').fill('edited');
      await save();
      await nav('扫描任务');
      await page.waitForFunction(() => Alpine.$data(document.body).canCreateSchedule());
      await field('开始方式').selectOption('later');
      const start = await page.evaluate(() => {
        const d = new Date(Date.now() + 7200000);
        d.setSeconds(31,0);
        return new Date(d.getTime() - d.getTimezoneOffset()*60000).toISOString().slice(0,19);
      });
      await field('扫描开始时间').fill(start);
      const schedule = await submit('/api/schedules', () => button('保存扫描计划').click(), 202);
      assert.equal((await schedule.json()).schedule.status,'waiting');
      const job = await submit('/api/jobs', () => page.evaluate(() => Alpine.$data(document.body).startWorkbenchJob()), 202);
      assert.ok((await job.json()).job.job_id);
      const ids = [job,schedule].map(response => response.request().postDataJSON().request_id);
      for (const id of ids) assert.match(id,/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
      assert.notEqual(ids[0],ids[1]);
    } else if (scenario === 'language') {
      const language = field('项目语言');
      const from = original.project.language, to = from === 'java' ? 'c_cpp' : 'java';
      if (from === 'c_cpp') await preset.selectOption('balanced');
      await language.selectOption(to);
      await page.getByText(/保存后将重置索引后端/).waitFor();
      await language.selectOption(from);
      await save();
      const unchanged = await saved();
      assert.deepEqual(unchanged.indexing,original.indexing);
      assert.deepEqual(unchanged.concurrency,original.concurrency);
      if (from === 'c_cpp') assert.equal(unchanged.scan.preset,'balanced');
      await language.selectOption(to);
      if (to === 'c_cpp') await field('目标 1 编译数据库').fill('compile_commands.json');
      await save();
    } else {
      const wiki = scenario === 'wiki';
      await preset.selectOption('balanced');
      await nav(wiki ? '项目知识库' : /误报记忆/);
      const response = await submit('/api/' + scenario + '/enable',
        () => button(wiki ? '一键启用知识库' : '一键启用误报记忆').click());
      const changes = wiki ? {mode:'active',auto_maintain:true} : {mode:'active',extraction:'auto_extract'};
      assert.deepEqual((await response.json()).changes,changes);
      const enabled = await saved();
      assert.equal(enabled.project[scenario].mode,'active');
      assert.equal(enabled.scan.preset,'fast');
      await nav('项目设置');
      assert.equal(await preset.inputValue(),'balanced');
      assert.equal(await page.getByLabel(wiki ? /^Wiki 模式/ : /^误报记忆模式/).inputValue(),'active');
      await save();
    }
    assert.deepEqual(errors,[]);
  } finally { await browser.close(); }
})().catch(error => {console.error(error); process.exitCode = 1;});
