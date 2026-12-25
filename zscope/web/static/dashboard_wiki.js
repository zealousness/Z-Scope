/* Project binding is supplied by dashboard_projects.js for every same-origin API request. */
window.ZScopeWiki = {
  wikiOverview: null, wikiBrief: null, wikiPins: '', wikiSavedPins: '', wikiConstraints: [], wikiResults: [],
  wikiQuery: '', wikiPage: null, wikiPreview: null, wikiReceipts: [], wikiBusy: false, wikiError: '',
  wikiKind: 'general', wikiDrop: false, wikiPoll: null,
  wikiBadges: {attention:0, conflicts:0}, wikiConflicts: null, wikiLoadId: 0,
  wikiRows: [], wikiLimit: 50, wikiConstraintLimit: 50, wikiConflictLimit: 20, wikiLoading: false,
  async loadWikiBadges() {
    const id = this.wikiLoadId;
    const badges = await this.managementRequest('wiki/badges');
    if (id === this.wikiLoadId) this.wikiBadges = badges;
  },
  wikiBadgeText() {
    const {attention, conflicts} = this.wikiBadges;
    return [this.wikiOverview?.task.status === 'running' && '重编中',
      attention && attention + ' 待处理', conflicts && conflicts + ' 条冲突'].filter(Boolean).join(' · ');
  },
  wikiTaskLabel() {
    const {task, sources_current:current} = this.wikiOverview;
    if (task.status === 'running') return task.stage === 'indexing' ? '正在索引文档' : '正在编译';
    if (task.status === 'failed') return task.error;
    if (current === false) return '文档有更新，待重编';
    return current || task.status === 'completed' ? '编译完成' : '等待编译';
  },
  wikiCompilerLabel() {
    const limits = this.wikiOverview?.task.compiler_limits;
    if (!limits) return '';
    return ['编译并发上限 ' + limits.wiki_compiler_workers,
      '上下文窗口 ' + limits.context_window + ' token',
      limits.max_tokens && '单次输出上限 ' + limits.max_tokens + ' token'].filter(Boolean).join(' · ');
  },
  wikiKindLabels: {
    module_boundary:'模块边界', public_api:'公共接口', entry_exposure:'入口范围', input_range:'输入范围',
    input_format:'输入格式', caller_precondition:'调用前提', return_contract:'返回值约定', error_contract:'错误处理',
    nullability:'空值约定', size_contract:'大小限制', ownership_acquire:'取得所有权', ownership_release:'释放所有权',
    ownership_transfer:'转移所有权', resource_lifecycle:'资源生命周期', requires_lock:'加锁要求', protects_state:'状态保护',
    lock_order:'加锁顺序', threading_contract:'线程约定', configuration_constraint:'配置要求', sanitizer_or_guard:'检查与保护',
    documented_exception:'文档例外', known_false_positive_pattern:'已知误报模式',
  },
  wikiConflictFiles(group) {
    const refs = group.items.flatMap(item => item.source_refs).map(id => this.wikiConflicts.sources[id]);
    return [...new Set(refs.map(ref => ref?.original_filename || ref?.relative_path).filter(Boolean))].join('、');
  },
  wikiSourceLabel(ref) {
    if (!ref) return '上次编译未保留出处';
    const {start_line:start, end_line:end} = ref;
    const lines = start ? ' · 第 ' + start + (end && end !== start ? '–' + end : '') + ' 行' : '';
    return this.wikiCitation(ref) + lines;
  },
  briefLabels: {system_overview:'系统概览', trust_boundaries:'信任边界', concurrency_model:'并发模型',
    lifecycle_conventions:'生命周期', deployment_assumptions:'部署前提', key_terms:'关键术语'},
  managementRequest(path, method = 'GET', data) {
    const options = {method};
    if (data !== undefined) Object.assign(options, {headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)});
    return this.projectFetch('/api/' + path, options);
  },
  async loadWiki() {
    const id = ++this.wikiLoadId;
    this.wikiError = ''; this.wikiLoading = true;
    try {
      const {project_brief, human_overrides, constraints, ...overview} = await this.managementRequest('wiki/dashboard');
      if (id !== this.wikiLoadId) return;
      this.wikiOverview = overview;
      this.wikiConflicts = null;
      this.wikiRows = overview.imports.concat(overview.documents);
      this.wikiBrief = project_brief;
      this.wikiConstraints = constraints || [];
      if (overview.mode === 'off') {
        this.wikiBadges = {attention:0, conflicts:0};
        return;
      }
      if (this.wikiPins === this.wikiSavedPins) this.wikiPins = human_overrides.join('\n');
      this.wikiSavedPins = human_overrides.join('\n');
      if (overview.task.status === 'running') this.pollWiki();
      const result = overview.status.available ? await this.managementRequest('wiki/conflicts') : {count:0};
      if (id !== this.wikiLoadId) return;
      if (overview.status.active?.revision_id !== result.revision_id) throw new Error('编译版本已变化，请刷新知识库。');
      this.wikiConflicts = result;
      if (result.count) this.wikiConstraints = constraints.filter(c => c.status !== 'conflicted');
      this.wikiBadges = {attention:overview.imports.filter(row => row.warnings?.length).length, conflicts:result.count};
    } catch (error) { if (id === this.wikiLoadId) this.wikiError = error.message; }
    finally { if (id === this.wikiLoadId) this.wikiLoading = false; }
  },
  async wikiAction(fn) {
    if (this.wikiBusy) return;
    this.wikiBusy = true; this.wikiError = '';
    try { await fn(); } catch (error) { this.wikiError = error.message; }
    finally { this.wikiBusy = false; }
  },
  async enableWiki() {
    await this.wikiAction(async () => {
      await this.enableKnowledgeSection('wiki');
      await this.loadWiki();
    });
  },
  async uploadWikiFiles(files) {
    if (!files?.length) return;
    const batch = Array.from(files);
    await this.wikiAction(async () => {
      const uploads = [];
      for (const file of batch) {
        const content = await new Promise((resolve,reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result).split(',')[1]);
          reader.onerror = () => reject(new Error('无法读取 ' + file.name));
          reader.readAsDataURL(file);
        });
        uploads.push({filename:file.name, content_base64:content, doc_kind:this.wikiKind});
      }
      const result = await this.managementRequest('wiki/imports/upload','POST',{files:uploads});
      this.wikiReceipts = result.receipts; this.$refs.wikiUpload.value = '';
      await this.loadWiki();
    });
  },
  async wikiDocument(row, action) {
    await this.wikiAction(async () => {
      const path = row.import_id ? 'wiki/imports/' + encodeURIComponent(row.import_id) : 'wiki/documents/' + encodeURIComponent(row.source_id);
      if (action === 'preview') {
        const result = await this.managementRequest(path + '/preview');
        this.wikiPreview = {title:row.title || row.relative_path, markdown:result.markdown};
        this.$nextTick(() => this.$refs.wikiClose?.focus()); return;
      }
      if (action === 'remove' && !window.confirm('移除托管文档「' + row.original_filename + '」？')) return;
      await this.managementRequest(path, action === 'remove' ? 'DELETE' : 'PATCH',
        action === 'remove' ? {} : {enabled:!row.enabled});
      await this.loadWiki();
    });
  },
  async compileWiki(savePins = false) {
    await this.wikiAction(async () => {
      const response = savePins
        ? await this.managementRequest('wiki/brief','PUT',{human_overrides:this.wikiPins.split('\n').map(s => s.trim()).filter(Boolean)})
        : await this.managementRequest('wiki/rebuild','POST',{});
      if (savePins) this.wikiSavedPins = response.human_overrides.join('\n');
      this.wikiOverview.task = response.task || response; this.pollWiki();
    });
  },
  pollWiki() {
    clearTimeout(this.wikiPoll);
    if (this.jobDestroyed) return;
    this.wikiPoll = setTimeout(async () => {
      if (this.jobDestroyed) return;
      try {
        const task = await this.managementRequest('wiki/rebuild');
        if (this.jobDestroyed) return;
        this.wikiOverview.task = task;
        if (task.status === 'running') this.pollWiki();
        else if (this.activeTab === 'wiki') await this.loadWiki();
      } catch (error) { this.wikiError = error.message; }
    }, 750);
  },
  resetWikiSearch() {
    this.wikiResults = [];
    this.wikiPage = null;
  },
  async searchWiki(more = false) {
    await this.wikiAction(async () => {
      const query = this.wikiQuery.trim();
      if (more && (this.wikiPage?.query !== query || this.wikiPage.next_offset == null)) return;
      if (!more) this.resetWikiSearch();
      const offset = more ? this.wikiPage.next_offset : 0;
      const page = await this.managementRequest('wiki/search', 'POST', {query, offset});
      if (query !== this.wikiQuery.trim()) return;
      if (more && page.total !== this.wikiPage?.total) {
        this.resetWikiSearch();
        throw new Error('检索结果已变化，请重新检索。');
      }
      this.wikiPage = {query, total:page.total, next_offset:page.next_offset};
      this.wikiResults = more ? this.wikiResults.concat(page.results) : page.results;
      if (!this.wikiResults.length) this.showToast('未找到匹配的章节','info');
    });
  },
  wikiCitation(item) {
    const page = item.page_range?.[0] || item.page_start;
    const end = item.page_range?.[1] || item.page_end;
    return [item.original_filename || item.source_name || item.relative_path, (item.heading_path || []).join(' / '),
      page ? '第 ' + page + (end && end !== page ? '–' + end : '') + ' 页' : ''].filter(Boolean).join(' · ');
  },
};
