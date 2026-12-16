(function () {
  'use strict';
  const R = window.ZScopeReport, $ = id => document.getElementById(id);
  const manifest = JSON.parse($('zscope-manifest').textContent);
  const documents = new Map(); let selected = '', busy = false;
  const PAGE_SIZE = 100, visible = new Map();
  const pause = () => new Promise(resolve => setTimeout(resolve, 0));
  let matched = [], page = 0, filterRun = 0, searchTimer, loading = false;
  function message(text) { $('message').textContent = text; }
  if (!manifest.views.default.length) $('view').value = 'with_needs_review';
  if (manifest.parts > 1) {
    const part = '第 ' + manifest.part + ' / ' + manifest.parts + ' 册';
    document.querySelector('.offline-header strong').append(' · ' + part);
    message('请打开本册 index.html 所在目录。每册独立复核，可按册导入目录或下载修改包。');
  }
  function dirty(doc) { return doc.status !== doc.savedStatus || doc.note !== doc.savedNote; }
  function anyDirty() { return [...documents.values()].some(dirty); }
  function draftKey(doc) { return JSON.stringify([doc.status, doc.note]); }
  function unprotectedDrafts() { return [...documents.values()].some(doc => dirty(doc) && doc.downloadedDraft !== draftKey(doc)); }
  function draft(doc) { return R.serialize(doc.original, doc.status, doc.note); }
  function current() { return documents.get(selected); }
  function updateRow(key) {
    const doc = documents.get(key), button = visible.get(key);
    if (doc && button) {
      button.classList.toggle('active', key === selected);
      button.firstChild.nodeValue = (dirty(doc) ? '● ' : '') + doc.title;
      button.lastChild.textContent = doc.status + ' · ' + doc.path;
    }
    $('dirty-label').textContent = current() && dirty(current()) ? '未保存' : '';
  }
  function drawPage(index) {
    const pages = Math.max(1, Math.ceil(matched.length / PAGE_SIZE));
    page = Math.max(0, Math.min(index, pages - 1));
    const fragment = document.createDocumentFragment();
    visible.clear();
    for (const key of matched.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE)) {
      const button = document.createElement('button'); button.type = 'button';
      button.append(document.createTextNode(''), document.createElement('small'));
      button.onclick = () => select(key); visible.set(key, button); updateRow(key);
      fragment.append(button);
    }
    $('issue-list').replaceChildren(fragment);
    $('issue-list').scrollTop = 0;
    $('count').textContent = `${matched.length} 条匹配 / ${documents.size} 条已读取 / ${manifest.issues.length} 条报告`;
    $('pages').hidden = pages <= 1;
    $('page-number').textContent = (page + 1) + ' / ' + pages;
    $('previous-page').disabled = !page;
    $('next-page').disabled = page + 1 === pages;
  }
  async function renderList(index = 0, delay = false) {
    const run = ++filterRun;
    clearTimeout(searchTimer);
    const query = $('search').value.toLowerCase(), status = $('status-filter').value;
    if (query && delay) {
      $('count').textContent = '正在搜索…';
      $('issue-list').replaceChildren(); $('pages').hidden = true;
      searchTimer = setTimeout(() => renderList(index), 120);
      return;
    }
    const view = new Set(manifest.views[$('view').value] || []), matches = [];
    let tick = performance.now();
    for (const [key, doc] of documents) {
      if (!view.has(key) || (status && status !== doc.status)) continue;
      if (!query || doc.note.toLowerCase().includes(query) || doc.original.toLowerCase().includes(query)) matches.push(key);
      if (query && performance.now() - tick > 12) {
        await pause();
        if (run !== filterRun) return;
        tick = performance.now();
      }
    }
    matched = matches; drawPage(index);
  }
  function select(key) {
    const previous = selected;
    selected = key; const doc = current(); if (!doc) return;
    // Incomplete Markdown can exist while typing; switching issues must retain that draft.
    let content = doc.original;
    try { if (dirty(doc)) content = draft(doc); } catch (_) { message('人工说明包含未闭合代码围栏或无效边界；草稿已保留，请修正后保存。'); }
    const result = R.mount($('report'), content);
    $('toc').replaceChildren();
    for (const item of result.toc) {
      const button = document.createElement('button'); button.textContent = item.label;
      button.onclick = () => R.jump($('report'), item.id); $('toc').append(button);
    }
    $('reading').scrollTop = 0; $('editor').hidden = false;
    $('review-status').value = doc.status; $('review-note').value = doc.note;
    $('review-preview').hidden = true; updateRow(previous); updateRow(key);
  }
  async function load(entries) {
    if (busy) { message('正在保存，请完成后再打开文件。'); return; }
    if (unprotectedDrafts()) { message('请先保存或下载当前修改，再重新打开文件。'); return; }
    const next = new Map(), expected = new Set(manifest.issues.map(item => item.issue_id));
    let tick = performance.now();
    for (const entry of entries) {
      const parsed = R.parse(entry.content), meta = parsed.metadata;
      if (meta.report_id !== manifest.report_id || !expected.has(meta.issue_id)) throw new Error('所选目录包含其他报告的 Markdown');
      if (next.has(meta.issue_id)) throw new Error('所选文件包含重复 issue');
      if (!parsed.region) throw new Error('Markdown 缺少本次复核区域，请重新导出');
      const title = parsed.body.match(/^# (.+)$/m)?.[1] || meta.issue_id;
      next.set(meta.issue_id, {id: meta.issue_id, path: entry.path, handle: entry.handle, original: entry.content, title, status: meta.validation_status, note: parsed.user_rebuttal,
        savedStatus: meta.validation_status, savedNote: parsed.user_rebuttal});
      if (performance.now() - tick > 24) {
        message(`正在解析 Markdown · ${next.size} / ${entries.length}`);
        await pause(); tick = performance.now();
      }
    }
    if (!next.size) throw new Error('未找到此报告的 Markdown 文件');
    if (unprotectedDrafts()) { message('读取期间修改了草稿，请先保存或下载。'); return; }
    documents.clear(); for (const [key, doc] of next) documents.set(key, doc);
    await renderList();
    select(documents.has(selected) ? selected : matched[0] || documents.keys().next().value);
    message(`已读取 ${documents.size} 条报告${next.size < manifest.issues.length ? '；部分文件缺失，当前只展示已读取条目' : ''}。本次说明留空的条目不会回写。`);
  }
  function setLoading(value) {
    loading = value;
    for (const id of ['open-files', 'open-directory', 'save-all', 'save-current', 'download-changes']) $(id).disabled = value;
    if (value) message('正在读取报告…');
  }
  async function openDirectory() {
    if (busy || loading) { message('请等待读写完成后再打开目录。'); return; }
    if (unprotectedDrafts()) { message('请先保存或下载当前修改，再打开其他目录。'); return; }
    if (!window.showDirectoryPicker) { $('directory-files').value = ''; $('directory-files').click(); return; }
    setLoading(true);
    try {
      const root = await window.showDirectoryPicker({mode: 'readwrite'});
      const entries = [];
      const folders = new Map();
      let totalBytes = 0, count = 0;
      async function readOne(item) {
        if (!R.safePath(item.path)) throw new Error('报告目录索引路径无效');
        let folder = root; const parts = item.path.split('/');
        try {
          let parent = '';
          for (const part of parts.slice(0, -1)) {
            parent += '/' + part;
            if (!folders.has(parent)) folders.set(parent, folder.getDirectoryHandle(part));
            folder = await folders.get(parent);
          }
          const handle = await folder.getFileHandle(parts.at(-1));
          const file = await handle.getFile();
          if (file.size > 16 * 1024 * 1024) throw new Error('Markdown 文件超过 16 MiB');
          totalBytes += file.size;
          if (totalBytes > 128 * 1024 * 1024 || ++count > 10000) throw new Error('报告数量或总大小超限');
          return {path: item.path, content: new TextDecoder('utf-8', {fatal:true}).decode(await file.arrayBuffer()), handle};
        } catch (error) { if (error.name !== 'NotFoundError') throw error; }
      }
      for (let at = 0; at < manifest.issues.length; at += 8) {
        const batch = await Promise.all(manifest.issues.slice(at, at + 8).map(readOne));
        entries.push(...batch.filter(Boolean));
        message(`正在读取目录 · ${at + batch.length} / ${manifest.issues.length}`);
      }
      await load(entries);
    } catch (error) {
      if (error.name === 'AbortError') { message('已取消目录选择；原有草稿保留。'); return; }
      message(`目录访问失败：${error.message}。可使用“选择 Markdown / ZIP”，编辑后下载修改包。`);
    } finally { setLoading(false); }
  }
  async function downloadChanges(changed) {
    // Keep editing available. Only the exact drafts included in this ZIP are protected.
    const snapshot = changed.map(({original, status, note}) => ({original, status, note}));
    message(`正在打包复核修改 · 0 / ${changed.length}`);
    await pause();
    await R.downloadReviews(snapshot, message);
    changed.forEach((doc, index) => { doc.downloadedDraft = draftKey(snapshot[index]); });
  }
  async function save(keys) {
    if (busy || loading) return; busy = true;
    try {
      const changed = keys.map(key => documents.get(key)).filter(doc => doc && dirty(doc));
      if (!changed.length) { message('没有需要保存的修改。'); return; }
      if (changed.some(doc => !doc.handle)) {
        await downloadChanges(changed);
        message('已下载修改包；请保留下载文件用于导入。当前草稿仍保留。'); return;
      }
      let saved = 0;
      for (const doc of changed) {
        const onDisk = new TextDecoder('utf-8', {fatal:true}).decode(await (await doc.handle.getFile()).arrayBuffer());
        if (onDisk !== doc.original) throw new Error(`文件已被外部修改：${doc.path}。已保存 ${saved} 条；剩余草稿保留，可下载修改包。`);
        const savedStatus = doc.status, savedNote = doc.note;
        const output = draft(doc);
        let writer;
        try { writer = await doc.handle.createWritable(); await writer.write(output); await writer.close(); }
        catch (error) { if (writer) { try { await writer.abort(); } catch (_) {} } throw error; }
        doc.original = output; doc.savedStatus = savedStatus; doc.savedNote = savedNote; saved++;
        updateRow(doc.id);
        if (saved % 50 === 0) message(`正在保存 · ${saved} / ${changed.length}`);
      }
      message(`已保存 ${saved} 个 Markdown 文件。`);
    } catch (error) { message(`保存失败：${error.message}；未成功保存的草稿仍保留。`); }
    finally { busy = false; renderList(page); }
  }
  for (const state of R.STATES) {
    for (const id of ['review-status','status-filter']) { const option = document.createElement('option'); option.value = state; option.textContent = state; $(id).append(option); }
  }
  $('open-directory').onclick = openDirectory;
  $('open-files').onclick = () => { $('files').value = ''; $('files').click(); };
  for (const id of ['files','directory-files']) $(id).onchange = async event => {
    if (busy || loading || !event.target.files.length) return;
    setLoading(true);
    try { await load(await R.readFiles(event.target.files, message)); }
    catch (error) { message(`读取失败：${error.message}`); }
    finally { setLoading(false); }
  };
  $('previous-page').onclick = () => drawPage(page - 1);
  $('next-page').onclick = () => drawPage(page + 1);
  $('search').oninput = () => renderList(0, true);
  for (const id of ['view','status-filter']) $(id).oninput = () => renderList();
  $('review-note').oninput = () => {
    if (!current()) return;
    current().note = $('review-note').value; updateRow(selected);
    if ($('search').value) renderList(page, true);
    if (!$('review-preview').hidden) $('review-preview').innerHTML = R.markdown(current().note);
  };
  $('review-status').onchange = () => {
    if (!current()) return;
    current().status = $('review-status').value; updateRow(selected);
    if ($('status-filter').value) renderList(page);
  };
  $('preview').onclick = () => { $('review-preview').hidden = !$('review-preview').hidden; $('review-preview').innerHTML = R.markdown(current()?.note || '*尚未填写*'); };
  $('save-current').onclick = () => save([selected]); $('save-all').onclick = () => save([...documents.keys()]);
  $('download-changes').onclick = async () => {
    if (busy || loading) return;
    busy = true;
    try {
      const changed = [...documents.values()].filter(doc => dirty(doc) || doc.note.trim());
      if (!changed.length) { message('没有可下载的复核修改。'); return; }
      await downloadChanges(changed);
      message('已下载复核修改包，可在线导入。');
    } catch (error) { message(error.message); }
    finally { busy = false; }
  };
  window.addEventListener('beforeunload', event => { if (anyDirty()) { event.preventDefault(); event.returnValue = ''; } });
})();
