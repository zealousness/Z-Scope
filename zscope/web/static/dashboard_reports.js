/* Alpine mixin: server-owned reports and incremental Markdown review import. */
window.ZScopeDashboardReports = {
  reportLoading: false, reportError: '', reportToc: [], reportRequest: 0,
  reportMarkdown: '', reviewPreview: false, importingReviews: false, exportingReport: false,
  offlineExportId: '', offlineDownload: '', offlineExportError: '', offlineImportId: '', importProgress: '',
  businessReview: null, businessDrafts: {}, savingBusinessReview: false, releaseDetails: null,
  async loadMarkdownReport(finding, options = {}) {
    const request = ++this.reportRequest;
    const quiet = Boolean(options?.quiet);
    if (!quiet) {
      this.releaseDetails?.(); this.releaseDetails = null;
      if (this.businessReview && !this.businessAnswersChanged()) delete this.businessDrafts[this.businessReview.draft_key];
      this.reportLoading = true; this.reportError = ''; this.reportToc = []; this.reportMarkdown = ''; this.reviewPreview = false; this.businessReview = null;
    }
    try {
      if (!finding?.issue_id) throw new Error('报告身份缺失，请刷新页面后重试');
      const query = new URLSearchParams({
        issue_id:finding.issue_id,
        build_context_id:finding.build_context_id || finding.acceptance?.build_context_id || '',
        details:'1',
      });
      if (this.reportView) query.set('view', this.reportView);
      if (this.findingsJobId) query.set('job_id', this.findingsJobId);
      const response = await fetch(`/api/issue_report?${query}`);
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
      if (request !== this.reportRequest) return;
      if ((this.findingsJobId || data.details) && data.report_id !== finding.report_id) {
        throw new Error('本轮结果已更新，请刷新列表后查看。');
      }
      if (data.details) {
        if (data.issue_id !== finding.issue_id) throw new Error('问题已变化，请刷新列表后查看。');
        if (quiet) { this.releaseDetails?.(); this.releaseDetails = null; }
        // Retain detail fields only for the selection. Restore the queue's
        // compact values on navigation without touching any editable fields.
        const previous = [];
        for (const key of ['wiki_excerpts','evidence_pack','related_needs_review_observations','related_needs_review_omitted',
                           'code_snippet','positive_evidence','negative_evidence','evidence_refs','call_path','path_constraints','call_paths']) {
          if (!(key in data.details)) continue;
          previous.push([key, key in finding, finding[key]]);
          finding[key] = data.details[key];
        }
        this.releaseDetails = () => {
          for (const [key, present, value] of previous) {
            if (present) finding[key] = value;
            else delete finding[key];
          }
        };
        if ('code_snippet' in data.details && this.activeCodeSnippet?.source === 'report') {
          this.activeCodeSnippet = this.defaultCodeSnippet(finding);
        }
      }
      this.reportError = '';
      this.reportMarkdown = data.markdown;
      if (data.business_review?.questions?.length) {
        const review = data.business_review;
        const key = `${review.report_id}:${review.issue_id}`;
        const draft = this.businessDrafts[key];
        if (draft && this.businessAnswersChanged(draft)) {
          draft.stale = draft.base_revision !== review.base_revision;
          this.businessReview = draft;
        } else {
          review.questions.forEach(q => { q.original_answer = q.answer; q.original_source_note = q.source_note; });
          review.draft_key = key;
          this.businessDrafts[key] = review;
          this.businessReview = review;
        }
      } else if (quiet && this.businessReview && !this.businessAnswersChanged()) {
        delete this.businessDrafts[this.businessReview.draft_key];
        this.businessReview = null;
      }
      // Full text is authoritative. Keep an existing local review draft across issue switches.
      if (!finding._validation_dirty && data.review?.validation_status) {
        finding.validation_status = data.review.validation_status;
        if ((!quiet || !this.rebuttalQuality) && finding.validation_status === 'rejected' && !this.findingReviewReadOnly?.()) {
          this.$nextTick(() => this.checkRebuttal?.(finding));
        }
        finding.user_rebuttal = data.review.user_rebuttal;
        this.resetFindingValidationBaseline(finding, {snapshotPending: finding._snapshot_sync_pending});
      }
      await this.$nextTick();
      if (request !== this.reportRequest || !this.$refs.markdownReport) return;
      this.reportToc = ZScopeReport.mount(this.$refs.markdownReport, data.markdown).toc;
      if (!quiet) this.$refs.reportScroll.scrollTop = 0;
    } catch (error) { if (request === this.reportRequest) this.reportError = error.message; }
    finally { if (!quiet && request === this.reportRequest) this.reportLoading = false; }
  },
  businessAnswersChanged(review = this.businessReview) {
    return !!review?.questions?.some(q => q.answer !== q.original_answer || q.source_note !== q.original_source_note);
  },
  reloadBusinessReview() {
    if (this.businessReview) delete this.businessDrafts[this.businessReview.draft_key];
    return this.loadMarkdownReport(this.selectedFinding);
  },
  async saveBusinessReview() {
    const review = this.businessReview;
    if (this.findingsReadOnly?.() || !review?.available || review.stale || this.savingBusinessReview || !this.businessAnswersChanged(review)) return;
    const answers = review.questions.filter(q => q.answer !== q.original_answer || q.source_note !== q.original_source_note)
      .map(({id, answer, source_note, expected_revision}) => ({id, answer, source_note, expected_revision}));
    if (answers.some(a => !a.source_note.trim())) { this.showToast('请填写每条回答的业务约定来源或说明', 'warning'); return; }
    this.savingBusinessReview = true;
    try {
      const response = await fetch('/api/business_review', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
        report_id: review.report_id, issue_id: review.issue_id, base_revision: review.base_revision, answers,
      })});
      const data = await response.json();
      if (!response.ok || !data.success) throw new Error(data.error || '业务前提保存失败');
      const saved = data.business_review;
      saved.draft_key = review.draft_key;
      saved.questions.forEach(q => { q.original_answer = q.answer; q.original_source_note = q.source_note; });
      this.businessDrafts[review.draft_key] = saved;
      if (this.businessReview?.draft_key === review.draft_key) this.businessReview = saved;
      this.showToast('业务前提已保存；下次扫描将重新核验受影响结论，历史报告保持原样', 'success');
    } catch (error) { this.showToast(error.message, 'error'); }
    finally { this.savingBusinessReview = false; }
  },
  jumpReport(id) { if (this.$refs.markdownReport) ZScopeReport.jump(this.$refs.markdownReport, id); },
  renderReviewPreview() { return ZScopeReport.markdown(this.selectedFinding?.user_rebuttal || '*尚未填写*'); },
  reportExchangeReady() {
    if (this.findingsJobId || this.findingsReadOnly?.()) return false;
    if (this.importingReviews || this.exportingReport || this.savingFindings || this.savingSingleFinding) return false;
    if (this.dirtyValidationFindings().length) { this.showToast('请先回写当前验证改动，再导入或导出；草稿已保留', 'warning'); return false; }
    return true;
  },
  offlineExportLabel() {
    if (this.offlineDownload) return this.offlineDownload;
    const progress = this.reportProgress?.exportId === this.offlineExportId && this.reportProgress?.export;
    if (!progress?.total) return this.reportReadLabel(false, '正在准备离线报告…');
    if (progress.processed === progress.total) return '正在打包离线阅读器…';
    const part = progress.parts > 1 ? ' · 第 ' + progress.parts + ' 册' : '';
    return '正在生成离线报告 · ' + progress.processed + ' / ' + progress.total + ' 条' + part;
  },
  async exportOfflinePage() {
    if (!this.reportExchangeReady()) return;
    this.exportingReport = true; this.offlineExportError = '';
    try {
      this.offlineExportId = this.workbenchId();
      const query = new URLSearchParams({split: '1', export_id: this.offlineExportId, delivery: 'browser'});
      const downloadURL = new URL(this.projectDownloadURL('/api/offline_report'), window.location.origin);
      const response = await this.trackReportRead(fetch('/api/offline_report?' + query));
      if (!response.ok) {
        const error = await response.json().catch(() => ({}));
        throw new Error(error.error || '离线导出失败（HTTP ' + response.status + '）');
      }
      if (response.headers.get('Content-Type')?.includes('application/json')) {
        const ready = await response.json();
        if (!ready.download_id) throw new Error('无法取得下载文件，请重新导出。');
        downloadURL.searchParams.set('download_id', ready.download_id);
        const link = document.createElement('a');
        link.href = downloadURL.href; link.download = 'zscope-report.zip'; link.click();
        const size = (ready.bytes / 1048576).toFixed(1);
        const parts = ready.parts > 1 ? ' · 共 ' + ready.parts + ' 册，解压后按册复核' : '';
        this.showToast('已请求浏览器下载 ' + size + ' MiB 的报告包' + parts + '。请在下载列表查看进度。', 'success');
        return;
      }
      const parts = Number(response.headers.get('X-ZScope-Report-Parts')) || 1;
      const size = Number(response.headers.get('Content-Length'));
      this.offlineDownload = '正在接收离线报告' + (size ? ' · ' + (size / 1048576).toFixed(1) + ' MiB' : '…');
      ZScopeReport.download(await response.blob(), 'zscope-report.zip', 'application/zip');
      this.showToast(parts > 1
        ? '已导出 ' + parts + ' 册，解压后分别打开各目录的 index.html，按册导入复核结果'
        : '已导出 Markdown 报告包，解压后打开 index.html', 'success');
    } catch (error) {
      this.offlineExportError = error instanceof TypeError ? '下载中断，请检查连接后重新导出。' : error.message;
      this.showToast(this.offlineExportError, 'error');
    } finally {
      this.exportingReport = false; this.offlineExportId = ''; this.offlineDownload = '';
    }
  },
  triggerOfflineImport() {
    if (!this.reportExchangeReady()) return;
    this.$refs.offlineImportInput.value = ''; this.$refs.offlineImportInput.click();
  },
  triggerDirectoryImport() {
    if (!this.reportExchangeReady()) return;
    this.$refs.reviewDirectoryInput.value = ''; this.$refs.reviewDirectoryInput.click();
  },
  offlineImportLabel() {
    const progress = this.offlineImportId && this.reportProgress?.importId === this.offlineImportId && this.reportProgress.import;
    if (!progress) return this.importProgress;
    if (progress.stage === 'load') return this.reportReadLabel(false, '正在读取当前报告…');
    const labels = {
      parse: '正在检查复核文件', compare: '正在核对线上版本', merge: '正在合并复核结果',
      snapshots: '正在同步快照', feedback: '正在保存复核记录', report: '正在写入报告'
    };
    const label = labels[progress.stage] || this.importProgress;
    if (!progress.total) return label + '…';
    return label + ' · ' + progress.processed + ' / ' + progress.total + (progress.stage === 'snapshots' ? ' 份' : ' 条');
  },
  async importOfflinePage(event) {
    if (!event.target.files?.length || !this.reportExchangeReady()) return;
    this.importingReviews = true; this.importProgress = '正在读取复核文件…';
    try {
      const progress = label => { this.importProgress = label; };
      const files = await ZScopeReport.readFiles(event.target.files, progress);
      const documents = await ZScopeReport.prepareImport(files, progress);
      if (this.dirtyValidationFindings().length) throw new Error('读取期间修改了草稿，请先回写后再导入。');
      this.importProgress = `正在核对 ${documents.length} 条复核记录并保存修改…`;
      this.offlineImportId = this.workbenchId();
      const response = await this.trackReportRead(fetch('/api/import_reviews', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({documents, import_id: this.offlineImportId})
      }));
      const result = await response.json(); if (!response.ok || !result.success) throw new Error(result.error || '导入失败');
      this.offlineImportId = ''; this.importProgress = '正在刷新复核结果…';
      this.showImportResults(result, documents);
      if (result.counts.updated) await this.refreshImportedReviews();
    } catch (error) { this.showToast(error.message, 'error'); }
    finally { this.importingReviews = false; this.offlineImportId = ''; this.importProgress = ''; }
  },
  async refreshImportedReviews() {
    const previousFinding = this.selectedFinding; this.reportViewCache = {}; this.reportViewRequests = {};
    await this.fetchFindingsForView(this.reportView, {force: true, previousFinding});
  },
  showImportResults(result, documents) {
    document.getElementById('review-import-dialog')?.remove();
    const dialog = document.createElement('dialog'); dialog.id = 'review-import-dialog'; dialog.className = 'review-dialog';
    const title = document.createElement('h2'); title.textContent = '人工复核导入结果'; dialog.append(title);
    const counts = document.createElement('p');
    const labels = {updated:'已更新', skipped_empty:'空说明跳过', unchanged:'无变更', conflict:'冲突', invalid:'格式错误', unmatched:'未匹配'};
    counts.textContent = Object.entries(result.counts).map(([key, n]) => `${labels[key] || key} ${n} 条`).join(' · '); dialog.append(counts);
    if (result.persistence?.snapshot_sync_pending) {
      const warning = document.createElement('p');
      warning.textContent = '报告已更新，部分快照同步失败或版本冲突。请刷新后核对并重新保存相关复核。';
      dialog.append(warning);
    }
    const problems = result.results.filter(item => ['conflict','invalid','unmatched'].includes(item.status));
    let shown = 0;
    const more = document.createElement('button'); more.className = 'wb-button wb-button-sm'; dialog.append(more);
    const showNext = () => {
      for (const item of problems.slice(shown, shown + 50)) {
        const row = document.createElement('article'); const name = document.createElement('strong');
        name.textContent = `${documents[item.index].path}：${item.message}`; row.append(name);
        if (item.status === 'conflict') this.appendReviewConflict(row, item, documents[item.index]);
        more.before(row); shown++;
      }
      more.hidden = shown >= problems.length;
      more.textContent = '继续查看（剩余 ' + (problems.length - shown) + ' 条）';
    };
    more.onclick = showNext; showNext();
    const close = document.createElement('button'); close.className = 'wb-button wb-button-sm'; close.textContent = '关闭'; close.onclick = () => dialog.close(); dialog.append(close);
    dialog.onclose = () => dialog.remove();
    document.body.append(dialog); dialog.showModal();
  },
  appendReviewConflict(row, item, documentValue) {
    const diff = document.createElement('div'); diff.className = 'review-diff';
    for (const [key, label] of [['baseline','导出时'],['current','线上当前'],['incoming','本次离线复核']]) {
      const column = document.createElement('div'); const title = document.createElement('strong'); title.textContent = `${label} · ${item[key].validation_status}`;
      const note = document.createElement('pre'); note.textContent = item[key].user_rebuttal || '（无人工说明）'; column.append(title, note); diff.append(column);
    }
    row.append(diff);
    if (item.context_changed) {
      const details = document.createElement('details'); const summary = document.createElement('summary'); summary.textContent = '证据或 Validator 上下文已变化，查看当前验证说明';
      const text = document.createElement('pre'); text.style.whiteSpace = 'pre-wrap'; text.textContent = item.validation_reasoning;
      details.append(summary, text); row.append(details);
    }
    const keep = document.createElement('button'); keep.className = 'wb-button wb-button-sm'; keep.textContent = '保留线上';
    keep.onclick = () => { row.textContent = '已保留线上结果'; };
    const apply = document.createElement('button'); apply.className = 'wb-button wb-button-primary wb-button-sm'; apply.textContent = '采用离线复核';
    apply.onclick = async () => {
      apply.disabled = true; keep.disabled = true;
      try {
        const response = await fetch('/api/import_reviews/resolve', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({documents:[{...documentValue, expected_revision:item.expected_revision}]})});
        const result = await response.json(); if (!response.ok || !result.success) throw new Error(result.error || '冲突处理失败');
        const next = result.results[0]; row.replaceChildren();
        if (next.status === 'conflict') {
          const changed = document.createElement('p'); changed.textContent = '线上结果再次变化，请重新比较。'; row.append(changed); this.appendReviewConflict(row, next, documentValue);
        } else {
          row.textContent = next.message;
          if (result.persistence?.snapshot_sync_pending) row.textContent += '，部分快照尚未同步，请刷新核对后重试。';
          if (next.status === 'updated') await this.refreshImportedReviews();
        }
      } catch (error) { this.showToast(error.message, 'error'); apply.disabled = false; keep.disabled = false; }
    };
    row.append(keep, apply);
  },
};
