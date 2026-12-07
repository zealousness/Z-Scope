/* Project binding is supplied by dashboard_projects.js for every same-origin API request. */
window.ZScopeWiki = {
  wikiOverview: null, wikiBrief: null, wikiPins: '', wikiSavedPins: '', wikiConstraints: [], wikiResults: [],
  wikiQuery: '', wikiPreview: null, wikiReceipts: [], wikiBusy: false, wikiError: '',
  wikiKind: 'general', wikiDrop: false, wikiPoll: null,
  wikiBadges: {attention:0, conflicts:0},
  async loadWikiBadges() { this.wikiBadges = await this.managementRequest('wiki/badges'); },
  briefLabels: {system_overview:'系统概览', trust_boundaries:'信任边界', concurrency_model:'并发模型',
    lifecycle_conventions:'生命周期', deployment_assumptions:'部署前提', key_terms:'关键术语'},
  managementRequest(path, method = 'GET', data) {
    const options = {method};
    if (data !== undefined) Object.assign(options, {headers:{'Content-Type':'application/json'}, body:JSON.stringify(data)});
    return this.projectFetch('/api/' + path, options);
  },
  async loadWiki() {
    this.wikiError = '';
    try {
      this.wikiOverview = await this.managementRequest('wiki/overview');
      await this.loadWikiBadges();
      if (this.wikiOverview.mode === 'off') return;
      const [brief, constraints] = await Promise.all(['brief','constraints'].map(part => this.managementRequest('wiki/' + part)));
      this.wikiBrief = brief.project_brief;
      if (this.wikiPins === this.wikiSavedPins) this.wikiPins = brief.human_overrides.join('\n');
      this.wikiSavedPins = brief.human_overrides.join('\n');
      this.wikiConstraints = constraints.constraints;
      if (this.wikiOverview.task.status === 'running') this.pollWiki();
    } catch (error) { this.wikiError = error.message; }
  },
  async wikiAction(fn) {
    if (this.wikiBusy) return;
    this.wikiBusy = true; this.wikiError = '';
    try { await fn(); } catch (error) { this.wikiError = error.message; }
    finally { this.wikiBusy = false; }
  },
  async enableWiki() {
    await this.wikiAction(async () => {
      await this.managementRequest('wiki/enable','POST',{}); await this.loadWiki();
      if (!this.configDirty) await this.loadStructuredConfig();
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
      this.wikiOverview = await this.managementRequest('wiki/overview');
      await this.loadWikiBadges();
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
      this.wikiOverview = await this.managementRequest('wiki/overview');
      await this.loadWikiBadges();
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
    this.wikiPoll = setTimeout(async () => {
      try {
        const task = await this.managementRequest('wiki/rebuild');
        this.wikiOverview.task = task;
        if (task.status === 'running') this.pollWiki();
        else if (this.activeTab === 'wiki') await this.loadWiki();
      } catch (error) { this.wikiError = error.message; }
    }, 750);
  },
  async searchWiki() {
    await this.wikiAction(async () => {
      this.wikiResults = (await this.managementRequest('wiki/search','POST',{query:this.wikiQuery})).results;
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
