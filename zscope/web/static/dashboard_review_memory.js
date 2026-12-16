window.ZScopeReviewMemory = {
  memoryOverview: null, memoryBadges: null,
  memoryPages: {pending:[], conflicts:[], baselines:[], patterns:[], suggestions:[]},
  memoryMore: {}, memoryPageLoading: {}, memoryOffsets: {}, memoryLoading: false, memoryLoadId: 0,
  memoryDrafts: {}, memoryBusy: false, memoryError: '', rebuttalQuality: null, rebuttalSequence: 0,
  async loadMemoryBadges() {
    const id = this.memoryLoadId;
    const data = await this.managementRequest('review_memory/badges');
    if (id === this.memoryLoadId) this.memoryBadges = data;
  },
  memoryBadgeText() {
    const {pending_count = 0, conflict_count = 0} = this.memoryOverview || this.memoryBadges || {};
    return pending_count || conflict_count ? `${pending_count} 待完善 · ${conflict_count} 冲突` : '';
  },
  async loadMemorySummary() {
    const id = ++this.memoryLoadId;
    this.memoryLoading = false;
    const data = await this.managementRequest('review_memory/summary');
    if (id === this.memoryLoadId) this.memoryOverview = data;
  },
  async loadMemoryCounts(id = this.memoryLoadId) {
    try {
      const data = await this.managementRequest('review_memory/report_counts');
      if (id === this.memoryLoadId && this.memoryOverview) Object.assign(this.memoryOverview, data);
    } catch (error) { if (id === this.memoryLoadId) this.memoryError = error.message; }
  },
  async loadMemoryPage(section, id = this.memoryLoadId) {
    if (this.memoryPageLoading[section]) return;
    this.memoryPageLoading[section] = true;
    try {
      const rows = this.memoryPages[section];
      const offset = this.memoryOffsets[section] || 0;
      const page = await this.managementRequest('review_memory/dashboard/' + section + '/' + offset);
      if (id !== this.memoryLoadId) return;
      const key = ({baselines:'dedup_key',patterns:'pattern_id',suggestions:'pattern_id'})[section] || 'review_id';
      const known = new Set(rows.map(row => row[key]));
      rows.push(...page.rows.filter(row => !known.has(row[key])));
      this.memoryOffsets[section] = offset + page.rows.length;
      this.memoryMore[section] = page.more;
      if (page.total != null) this.memoryOverview[section==='patterns'?'pattern_count':'promotion_count'] = page.total;
    } catch (error) { if (id === this.memoryLoadId) this.memoryError = error.message; }
    finally { if (id === this.memoryLoadId) this.memoryPageLoading[section] = false; }
  },
  async loadMemory() {
    const id = ++this.memoryLoadId;
    this.memoryError = ''; this.memoryLoading = true;
    try {
      const summary = await this.managementRequest('review_memory/summary');
      if (id !== this.memoryLoadId) return;
      this.memoryOverview = summary;
      this.memoryPages = {pending:[], conflicts:[], baselines:[], patterns:[], suggestions:[]};
      this.memoryMore = {}; this.memoryPageLoading = {}; this.memoryOffsets = {};
      if (this.memoryOverview.mode === 'off') return;
      // Current report counts may require a cold index. They do not gate any editor.
      void this.loadMemoryCounts(id);
      await Promise.all([
        this.loadMemoryPage('patterns',id), this.loadMemoryPage('suggestions',id), this.loadMemoryPage('baselines',id),
        summary.pending_count && this.loadMemoryPage('pending',id),
        summary.conflict_count && this.loadMemoryPage('conflicts',id)]);
    } catch (error) { if (id === this.memoryLoadId) this.memoryError = error.message; }
    finally { if (id === this.memoryLoadId) this.memoryLoading = false; }
  },
  async memoryAction(path, data, method = 'POST') {
    if (this.memoryBusy) return;
    this.memoryError = ''; this.memoryBusy = true;
    try {
      if (path === 'enable') {
        await this.enableKnowledgeSection('review_memory');
      } else {
        const result = await this.managementRequest('review_memory/' + path, method, data);
        if (result.saved === false) throw new Error(result.warning_message);
      }
      await this.loadMemory();
    } catch (error) { this.memoryError = error.message; }
    finally { this.memoryBusy = false; }
  },
  canPromote(pattern, destination) {
    return !this.memoryBusy && !pattern.promotions?.[destination] &&
      pattern.rebuttal_quality === 'actionable' && ['advisory','proposed','semantic_only'].includes(pattern.status) &&
      (destination !== 'project_semantics' || this.memoryOverview?.language === 'c_cpp');
  },
  async promotePattern(pattern, destination) {
    if (!this.canPromote(pattern, destination)) return;
    await this.memoryAction('patterns/' + encodeURIComponent(pattern.pattern_id) + '/promote', {
      target: pattern.promotion_suggestion.target, destination, suggestion_version: pattern.suggestion_version,
    });
  },
  async openPromotion(pattern) {
    const receipts = pattern.promotions;
    if (receipts.project_semantics) {
      this.navigate('semantics');
      await this.semOpenEntry({collection:'interfaces', id:receipts.project_semantics.interface_id});
    } else {
      this.navigate('wiki');
      const receipt = receipts.wiki_constraint || receipts.project_brief;
      await this.wikiDocument({import_id:receipt.import_id, title:'已升级的约束文档'}, 'preview');
    }
  },
  findingBinding(item) {
    return {report_id:item.report_id, issue_id:item.issue_id,
      build_context_id:item.build_context_id || item.evidence_pack?.build_context_id || ''};
  },
  async checkRebuttal(item) {
    const sequence = ++this.rebuttalSequence;
    this.rebuttalQuality = null;
    if (!item?.issue_id || item.validation_status !== 'rejected' || !this.projectPickerEnabled) return;
    const draft = item.user_rebuttal || '';
    try {
      const result = await this.managementRequest('review_memory/evaluate_rebuttal','POST',{...this.findingBinding(item), rebuttal:draft});
      if (sequence === this.rebuttalSequence && item.issue_id === this.selectedFinding?.issue_id
        && draft === (this.selectedFinding.user_rebuttal || '')) this.rebuttalQuality = result;
    } catch (error) { if (sequence === this.rebuttalSequence) this.showToast(error.message,'error'); }
  },
  async refineRebuttal(item) {
    if (this.memoryBusy) return;
    this.memoryBusy = true;
    const draft = item.user_rebuttal || '';
    try {
      const result = await this.managementRequest('review_memory/refine_rebuttal','POST',{...this.findingBinding(item), draft});
      if (this.selectedFinding === item && (item.user_rebuttal || '') === draft) {
        this.setFindingUserRebuttal(item, result.draft); this.checkRebuttal(item);
      }
    } catch (error) { this.showToast(error.message,'error'); }
    finally { this.memoryBusy = false; }
  },
  async restoreSuppression(item) {
    if (this.memoryBusy) return;
    const jobId = this.findingsJobId;
    const reportId = this.currentReportId;
    this.memoryBusy = true;
    try {
      await this.managementRequest('review_memory/overturn','POST',this.findingBinding(item));
      this.followEditedProjectReport(jobId, reportId);
      delete this.reportViewCache.with_needs_review;
      await this.fetchFindingsForView('suppressed',{force:true});
      void this.loadMemorySummary().catch(error=>{this.memoryError=error.message;});
      this.showToast('已恢复到含需复核视图','success');
    } catch (error) { this.showToast(error.message,'error'); }
    finally { this.memoryBusy = false; }
  },
  memoryStateLabel(state) {
    return ({advisory:'已启用',disabled:'已停用',stale:'已失效',deprecated:'已废弃',proposed:'候选',
      local_only:'仅同点生效',needs_clarification:'待补充',proposal_failed:'抽取失败',conflict_warning:'源码冲突',
      semantic_only:'仅语义参考',superseded:'已替代'})[state] || state;
  },
};
