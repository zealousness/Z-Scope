const {chromium}=require(process.env.ZSCOPE_UI_PLAYWRIGHT_MODULE);
const assert=require('node:assert/strict');
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.ZSCOPE_UI_CHROMIUM});
  const page=await browser.newPage({viewport:{width:1360,height:1050}});
  const errors=[];
  page.on("pageerror",e=>errors.push(e.message));
  page.setDefaultTimeout(12000);
  try {
    await page.goto(process.argv[2],{waitUntil:'networkidle'});
    const catalog=page.locator('.sem-catalogue');
    const action=async(click,term)=>{
      const done=page.waitForResponse(r=>r.url().includes('semantics/entries?') && r.url().includes(term) && r.ok());
      await click();
      await done;
      await catalog.getByText("正在读取资源目录…").waitFor({state:'hidden'});
    };
    await action(()=>catalog.getByRole("button",{name:"全部接口"}).click(),"state=interfaces");
    await action(()=>catalog.getByLabel("接口类别").selectOption("memory"),"category=memory");
    await action(()=>catalog.getByLabel("入口类型").selectOption("macro"),"kind=macro");
    assert.equal(await catalog.locator(".sem-resource-evidence").count(),0);
    for(const key of ["XXALLOC","HYBRID_ALLOC"]){
      const card=catalog.locator(".sem-resource").filter({hasText:key}).first();
      await card.locator("summary").first().click();
      const choice=card.getByRole("checkbox",{name:new RegExp(key)}).first();
      assert.equal(await choice.isChecked(),false);
      await choice.check();
      if(key==="XXALLOC"){
        await card.getByLabel("备注").fill("手工补充");
        await card.getByText("定义、调用样例与构建依据").first().click();
        await card.locator("pre").filter({hasText:"#define XXALLOC"}).first().waitFor();
        await card.locator("summary").first().click();
        await card.locator(".sem-resource-evidence").waitFor({state:"detached"});
        await card.locator("summary").first().click();
        await choice.waitFor();
        assert.equal(await choice.isChecked(),true);
        assert.equal(await card.getByLabel("备注").inputValue(),"手工补充");
      }
    }
    const save=catalog.getByRole("button",{name:"确认并保存所选关系"});
    await action(()=>save.click(),"kind=macro");
    await catalog.getByText(/已保存 2 条目录决定/).waitFor();
    await page.setViewportSize({width:390,height:844});
    await action(()=>catalog.getByLabel("筛选登记状态").selectOption("registered"),"decision=registered");
    assert.equal(await catalog.locator(".sem-resource").count(),2);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),true);
    assert.deepEqual(errors,[]);
  }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
