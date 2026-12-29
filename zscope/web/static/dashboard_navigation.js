/* URL state is a locator only. Existing report/job loaders retain authority. */
const ZSCOPE_ROUTE_TABS = ['overview','prepare','jobs','findings','acceptance','coverage','project','rules','config','stats','warnings','semantics','wiki','review_memory'];
// Show the linked page while project/semantic bootstrap is still loading; the
// data binding itself is restored later by restoreNavigationRoute().
function zscopeInitialTab() {
  try {
    const tab = new URLSearchParams(String(window.location?.hash || '').replace(/^#/,'')).get('tab');
    return ZSCOPE_ROUTE_TABS.includes(tab) ? tab : 'overview';
  } catch (_error) { return 'overview'; }
}
// Display names only. Query values, workbook keys and report identities stay verbatim.
const ZSCOPE_UI_LABELS = {
  alignment: '内存对齐',
  alloc_free_mismatch: '分配与释放方式不匹配',
  authz_bypass: '授权绕过',
  bad_parameter_or_api_misuse: '参数或接口使用不当',
  bounds: '边界检查',
  buffer_overread: '缓冲区越界读取',
  buffer_underflow: '缓冲区下界越界',
  busy_loop: '忙等待循环',
  byte_order_logic: '字节序处理错误',
  callback_self_destroy_race: '回调自销毁竞争',
  code_injection: '代码注入',
  command_injection: '命令注入',
  concurrency_race: '并发竞争',
  cors_misconfiguration: '跨域访问配置不当',
  crypto_misuse: '加密接口误用',
  deadlock: '死锁',
  double_checked_locking: '双重检查锁',
  double_free: '重复释放',
  dynamic_array_race: '动态数组竞争',
  dynamic_class_loading: '动态类加载',
  fd_encoding_mismatch: '文件描述符编码不匹配',
  fd_leak: '文件描述符泄漏',
  fd_type_mismatch: '文件描述符类型不匹配',
  file_type_validation: '文件类型校验',
  file_upload: '文件上传',
  format_string: '格式字符串',
  global_mode_race: '全局模式竞争',
  header_injection: '请求或响应头注入',
  heap_overflow: '堆溢出',
  held_lock_callback: '持锁调用回调',
  incomplete_cleanup: '清理不完整',
  infinite_loop: '无限循环',
  insecure_cookie: 'Cookie 配置不安全',
  insecure_file_permission: '文件权限不安全',
  insecure_tls: 'TLS 配置不安全',
  integer_overflow: '整数溢出',
  invalid_free: '无效释放',
  jndi_injection: 'JNDI 注入',
  jpa_injection: 'JPA 查询注入',
  jwt_misuse: 'JWT 使用不当',
  key_generation_race: '键生成竞争',
  key_truncation: '键被截断',
  ldap_injection: 'LDAP 注入',
  lock_protocol_violation: '加锁协议违规',
  log_amplification: '日志放大',
  logic_error: '逻辑错误',
  lost_wakeup: '唤醒丢失',
  memory_leak: '内存泄漏',
  missing_refcount: '缺少引用计数',
  missing_unlock: '缺少解锁',
  nosql_injection: 'NoSQL 注入',
  null_pointer_dereference: '空指针解引用',
  object_publication: '对象发布',
  off_by_one: '边界偏差一位',
  open_redirect: '开放重定向',
  out_of_bounds_write: '越界写入',
  out_of_range_pointer_offset: '指针偏移越界',
  path_traversal: '路径遍历',
  permission: '权限检查',
  premature_destroy: '对象过早销毁',
  protocol_mixup: '协议混用',
  protocol_validation: '协议校验',
  race: '竞态条件',
  reader_state_race: '读取状态竞争',
  realloc_misuse: '内存重新分配不当',
  refcount_race: '引用计数竞争',
  reflection_injection: '反射注入',
  regex_dos: '正则表达式拒绝服务',
  registration_race: '注册竞争',
  resource_allocation_without_limits: '资源分配缺少限制',
  resource_exhaustion: '资源耗尽',
  resource_leak: '资源泄漏',
  secret_exposure: '密钥泄露',
  semantic_mismatch: '语义不匹配',
  sensitive_info_exposure: '敏感信息泄露',
  sensitive_log: '日志包含敏感信息',
  shared_memory_race: '共享内存竞争',
  signal_deadlock: '信号处理死锁',
  signal_race: '信号处理竞争',
  signed_unsigned: '有符号与无符号数混用',
  sigpipe_unhandled: '未处理断管信号',
  size_limit_mismatch: '大小限制不匹配',
  slot_race: '槽位竞争',
  sql_injection: 'SQL 注入',
  ssrf: '服务端请求伪造',
  stack_escape: '栈地址逃逸',
  stack_overflow: '栈溢出',
  stale_fd: '文件描述符已失效',
  state_inconsistency: '状态不一致',
  state_machine: '状态机错误',
  temp_file_risk: '临时文件风险',
  template_injection: '模板注入',
  toctou: '检查与使用之间的竞争',
  type_confusion: '类型混淆',
  unchecked_allocation: '未检查分配结果',
  unchecked_return: '未检查返回值',
  uninitialized_output: '输出未初始化',
  uninitialized_pointer: '指针未初始化',
  uninitialized_read: '读取未初始化数据',
  unsafe_deserialization: '不安全的反序列化',
  unsynchronized_shared_state: '共享状态未同步',
  untrusted_pointer: '不可信指针',
  use_after_free: '释放后使用',
  version_filtering: '版本筛选',
  weak_crypto: '弱加密',
  weak_random: '弱随机数',
  xpath_injection: 'XPath 注入',
  xss: '跨站脚本',
  xxe: 'XML 外部实体',
  cpp_clang_cfg: 'C/C++ 控制流分析',
  cpp_clang_matcher: 'C/C++ 语法树匹配',
  cpp_graph: 'C/C++ 图分析',
  cpp_regex: 'C/C++ 文本匹配',
  java_local: 'Java 本地分析',
  yaml_pack: 'YAML 规则包',
  python_provider: 'Python 规则提供器',
  bounds_and_integer: '边界与整数',
  concurrency_lock_order: '并发与锁顺序',
  java_authz: 'Java 授权',
  java_concurrency: 'Java 并发',
  java_crypto: 'Java 加密',
  java_deserialization: 'Java 反序列化',
  java_injection: 'Java 注入',
  java_resource_lifecycle: 'Java 资源生命周期',
  java_web_security: 'Java Web 安全',
  null_and_failure: '空值与失败处理',
  ownership_contract: '所有权约定',
  resource_lifecycle: '资源生命周期',
  shared_state_race: '共享状态竞争',
  string_and_format: '字符串与格式',
  temporal_memory: '内存生命周期',
  enabled: '已启用',
  disabled: '已停用',
  unavailable: '不可用',
  enabled_by_default: '默认启用',
  enabled_by_config: '配置已启用',
  disabled_by_default: '默认停用',
  disabled_by_config: '配置已停用',
  experimental: '实验性',
  stable: '稳定',
  c_cpp: 'C/C++',
  java: 'Java',
  unified: '综合分析',
  linux_user: 'Linux 用户态',
  builtin: '内置规则',
  source_text: '源码文本',
  clang_structure: 'Clang 语法结构',
  java_structure: 'Java 语法结构',
  call_graph: '调用关系图',
  contract_review: '接口约定审阅',
  affected_interfaces: '受影响接口',
  caller_constraints: '调用方约束',
  concurrency_group: '并发分组',
  concurrent_with: '可同时调用',
  confidence: '置信度',
  context: '上下文',
  contract: '接口约定',
  description: '说明',
  name: '名称',
  dispatcher_name: '分发器名称',
  error_path_cleanup_required: '错误路径需要清理',
  file_path: '文件路径',
  graph_minimum_proven: '调用图已证实的最低条件',
  handler_kind: '处理器类型',
  handler_name: '处理器名称',
  intents: '函数用途',
  kind: '种类',
  message_type: '消息类型',
  minimum_proven: '已证实的最低条件',
  minimum_scope: '最小适用范围',
  needs_finit: '需要结束清理',
  notes: '备注',
  pair: '配对接口',
  pending_conditions: '待确认条件',
  pointer_location: '指针位置',
  review_id: '审阅编号',
  scope: '适用范围',
  signature: '函数签名',
  source: '来源',
  source_evidence: '来源证据',
  status: '状态',
  symbol_name: '符号名称',
  symbol_type: '符号类型',
  target_functions: '目标函数',
  resource: '资源',
  lock: '锁',
  dispatcher: '分发器',
  module_lifecycle: '模块生命周期',
  pointer_targets: '函数指针目标',
  function_intents: '函数用途',
  memory: '内存',
  resources: '资源',
  async_lifecycle: '异步生命周期',
  ready: '就绪',
  building: '构建中',
  error: '出错',
  unknown: '未知',
  supports_vision: '支持图像输入',
  max_tokens: '最大输出长度（token）',
  context_window: '上下文窗口容量（token）',
  timeout: '超时时间（秒）',
  max_retries: '最多重试次数',
  base_url_rate_limit_per_minute: '每个地址每分钟请求上限',
  base_url_max_concurrent_requests: '每个地址的同时请求上限',
  retry_until_available: '持续重试直到服务可用',
  supports_structured_output: '支持结构化输出',
};
const _zscopeFindingQueueMaps = new WeakMap();
function _zscopeUnwrap(value) {
  return value && typeof Alpine !== 'undefined' && typeof Alpine.raw === 'function' ? Alpine.raw(value) : value;
}

window.ZScopeNavigation = {
  uiLabel(value, custom = '自定义项') {
    const key = String(value ?? '');
    if (!key) return '—';
    if (key.startsWith('backend_capability_missing:')) return '当前后端缺少所需能力';
    return Object.hasOwn(ZSCOPE_UI_LABELS, key) ? ZSCOPE_UI_LABELS[key] : key.includes('_') ? custom : key;
  },
  // Server diagnostics are English contract text; known shapes get a Chinese
  // explanation while the original configuration path and names stay visible.
  diagnosticText(value) {
    const text = String(value ?? '').trim();
    if (!text) return '';
    return text.replace(/(\S+) references unset environment variable\(s\): ([^\n]+?)\.?$/m,
      (_match, path, names) => `配置项 ${path} 引用的环境变量未设置：${names}。请在启动 Z-SCOPE 的环境中设置后重新检查。`);
  },
  fullDisplayPath(path) {
    const value = String(path || '');
    if (!value || /^(?:[\\/]|[A-Za-z]:[\\/]|\$)/.test(value)) return value;
    const root = this.projectRootPath();
    return root ? (root === '/' ? root : root + '/') + value.replace(/^\.\//, '') : value;
  },
  pathControl(readPath, empty = '尚未提供', showRoot = false) {
    const full = () => this.fullDisplayPath(readPath());
    return {
      ':title': full,
      ':disabled': () => !full(),
      ':aria-label': () => full() ? '复制完整路径 ' + full() : empty,
      'x-text': () => readPath() ? (showRoot ? readPath() : this.displayPath(readPath())) : empty,
      '@click': () => this.copyText(full(), '完整路径已复制'),
    };
  },
  activeTab: zscopeInitialTab(), mobileNavigationOpen: false, detailSection: 'report', routeError: '',
  reportView: 'with_needs_review',
  findingAcceptanceFilter: 'active', findingFileFilter: '', findingBuildFilter: '',
  findingQueue: [], findingFacets: {}, findingIndex: -1, findingStart: 0, findingLimit: 50,
  navigationRestoring: false, navigationSequence: 0,
  showFindingFilters: false, showShortcutHelp: false, activeReportSection: '', inferredRootCache: null, _buildTagSource: null, _buildTagKeys: new Set(),
  pageTitle() { return ({wiki:'项目知识库',review_memory:'误报记忆',semantics:'项目原语',overview:'项目概览',prepare:'扫描任务',jobs:'扫描任务',findings:'问题工作台',acceptance:'问题工作台',coverage:'覆盖与诊断',project:'项目设置',rules:'项目设置',config:'项目设置',warnings:'覆盖与诊断',stats:'覆盖与诊断'})[this.activeTab] || '项目概览'; },
  pageSubtitle() { return ({prepare:'新建扫描',jobs:'运行与历史',acceptance:'验收视图',coverage:'扫描覆盖',warnings:'工具与配置告警',stats:'统计',project:'工程与模型',rules:'规则目录',config:'业务模型'})[this.activeTab] || ''; },
  projectName() { return this.savedProjectRoot().split(/[\\/]/).filter(Boolean).pop() || '当前工程'; },
  navigationGroup() { return ({prepare:'jobs',acceptance:'findings',config:'project',rules:'project',warnings:'coverage',stats:'coverage'})[this.activeTab] || this.activeTab; },
  severityLabel(value) { return ({critical:'严重',high:'高危',medium:'中危',low:'低危'})[String(value || '').toLowerCase()] || '严重度待定'; },
  validationLabel(value) { return ({validated:'已验证',rejected:'误报',needs_review:'需复核',pending:'待处理',uncertain:'不确定',unvalidated:'未验证'})[value] || '状态待核实'; },
  // Who set the current validation status. Report-level attribution covers the
  // automated decision; a saved or drafted human review always takes precedence.
  validationSource(finding) {
    if (!finding) return '';
    if (finding._validation_dirty || finding.validation_source === 'human' || String(finding.user_rebuttal || '').trim()) return 'human';
    if (['pending','unvalidated'].includes(String(finding.validation_status || 'pending'))) return '';
    return ({human:'human',validator_llm:'ai',deterministic_proof:'rule',dynamic_reproduction:'repro'})[finding.attribution?.decided_by] || '';
  },
  validationSourceLabel(finding) { return ({human:'人工',ai:'AI',rule:'规则',repro:'复现'})[this.validationSource(finding)] || ''; },
  validationSourceTitle(finding) { return ({human:'由人工复核设置',ai:'由 AI 验证器给出',rule:'由确定性规则证明给出',repro:'由动态复现给出'})[this.validationSource(finding)] || ''; },
  validationBadgeText(finding) { const source = this.validationSourceLabel(finding); return this.validationLabel(finding?.validation_status || 'pending') + (source ? ' · ' + source : ''); },
  coverageGapCount() { return Array.isArray(this.acceptanceCoverage?.gaps) ? this.acceptanceCoverage.gaps.length : '未测量'; },
  // Count each facet with just its own filter lifted, in the same pass as the queue.
  filteredFindings(facets = null) {
    const query = String(this.filterQuery || '').trim().toLowerCase();
    const file = this.findingFileFilter, build = this.findingBuildFilter, acceptance = this.findingAcceptanceFilter;
    const rules = this.findingFilters || [];
    const statuses = rules.filter(rule => rule.field === 'validation_status');
    const severities = rules.filter(rule => rule.field === 'impact_level');
    const other = rules.filter(rule => rule.field !== 'validation_status' && rule.field !== 'impact_level');
    const add = (field, value) => {
      const counts = facets[field] ||= Object.create(null);
      counts[value] = (counts[value] || 0) + 1;
    };
    return (this.findings || []).filter(finding => {
      if (file && !String(finding.location || finding.file_path || '').includes(file)) return false;
      if (build && !String(finding.build_context_id || finding.acceptance?.build_context_id || '').includes(build)) return false;
      if (other.some(rule => !this.matchesFindingRule(finding, rule))) return false;
      if (query && !this.findingSearchText(finding).includes(query)) return false;
      const state = this.acceptanceState(finding);
      const included = acceptance === 'all' || (acceptance === 'active' ? state !== 'ruled_out' : state === acceptance);
      const status = statuses.every(rule => this.matchesFindingRule(finding, rule));
      const severity = severities.every(rule => this.matchesFindingRule(finding, rule));
      if (facets) {
        if (status && severity) {
          add('acceptance', 'all');
          if (state !== 'ruled_out') add('acceptance', 'active');
          add('acceptance', state);
        }
        if (included && severity) add('validation_status', finding.validation_status || 'pending');
        if (included && status) add('impact_level', String(finding.impact_level || '').toLowerCase());
      }
      return included && status && severity;
    });
  },
  refreshFindingQueue() {
    const facets = {};
    const queue = this.activeTab === 'findings' && !this.routeError ? this.sortedFindings(facets) : [];
    const indexMap = new Map();
    for (let i = 0; i < queue.length; i++) {
      indexMap.set(_zscopeUnwrap(queue[i]), i);
    }
    _zscopeFindingQueueMaps.set(_zscopeUnwrap(queue), indexMap);
    this.findingQueue = queue;
    this.findingFacets = facets;
    this.findingStart = 0;
    this.findingLimit = 50;
  },
  findingFacetCount(field, value) {
    return this.findingFacets[field]?.[value] || 0;
  },
  locateSelectedFinding() {
    const rawQueue = _zscopeUnwrap(this.findingQueue);
    const map = rawQueue ? _zscopeFindingQueueMaps.get(rawQueue) : null;
    const index = map
      ? (this.selectedFinding ? (map.get(_zscopeUnwrap(this.selectedFinding)) ?? -1) : -1)
      : this.findingQueue.indexOf(this.selectedFinding);
    this.findingIndex = index;
    if (index >= 0 && (index < this.findingStart || index >= this.findingStart + this.findingLimit)) {
      this.findingStart = Math.floor(index / 50) * 50;
      this.findingLimit = 50;
    }
  },
  activeFindingFilterChips() {
    const chips = [];
    if (this.findingAcceptanceFilter !== 'active') chips.push({key:'acceptance', label:'系统结论：' + (this.findingAcceptanceFilter === 'all' ? '全部问题' : this.acceptanceLabel(this.findingAcceptanceFilter))});
    for (const rule of (this.findingFilters || [])) {
      if (rule.field === 'validation_status' && rule.values?.length) chips.push({key:'rule:' + rule.id, label:'验证状态：' + rule.values.map(value => this.validationLabel(value)).join(' / ')});
      else if (rule.field === 'impact_level' && rule.value) chips.push({key:'rule:' + rule.id, label:'严重度：' + this.severityLabel(rule.value)});
      else if (rule.field !== 'validation_status' && rule.field !== 'impact_level' && String(rule.value ?? '').trim()) chips.push({key:'rule:' + rule.id, label:'高级条件：' + String(rule.value).trim()});
    }
    if (this.findingFileFilter) chips.push({key:'file', label:'文件：' + this.findingFileFilter});
    if (this.findingBuildFilter) chips.push({key:'build', label:'构建：' + this.findingBuildFilter});
    if (String(this.filterQuery || '').trim()) chips.push({key:'query', label:'搜索：' + String(this.filterQuery).trim()});
    return chips;
  },
  clearFindingFilterChip(key) {
    if (key === 'acceptance') this.findingAcceptanceFilter = 'active';
    else if (key === 'file') this.findingFileFilter = '';
    else if (key === 'build') this.findingBuildFilter = '';
    else if (key === 'query') this.filterQuery = '';
    else if (key.startsWith('rule:')) this.findingFilters = (this.findingFilters || []).filter(rule => 'rule:' + rule.id !== key);
  },
  clearAllFindingFilters() {
    this.findingAcceptanceFilter = 'active'; this.findingFileFilter = ''; this.findingBuildFilter = '';
    this.filterQuery = ''; this.findingFilters = [];
  },
  // Filters folded into the panel; acceptance and search stay visible above it.
  hiddenFindingFilterCount() { return this.activeFindingFilterChips().filter(chip => !['acceptance','query'].includes(chip.key)).length; },
  savedProjectRoot() {
    const dir = path => String(path || '').replace(/\\/g,'/').replace(/\/[^/]*$/,'');
    return this.preparation?.project?.root || this.currentProject?.root ||
      dir(this.preparation?.config_path || this.currentProject?.config_path || this.savedConfigPath) ||
      this.structuredConfig?.project?.root || '';
  },
  projectRootPath() {
    const explicit = this.savedProjectRoot();
    if (explicit) return String(explicit).replace(/\\/g,'/').replace(/\/+$/,'') || '/';
    // Reports usually pair a scan-machine absolute path with a project-relative
    // coordinate; their difference is the project root used for display only.
    if (this.inferredRootCache?.report === this.currentReportId) return this.inferredRootCache.root;
    let root = '';
    for (const finding of (this.findings || []).slice(0, 80)) {
      const absolute = String(this.findingModulePath?.(finding) || '').replace(/\\/g,'/');
      if (!absolute.startsWith('/') && !/^[A-Za-z]:\//.test(absolute)) continue;
      for (const raw of [finding.sink_loc, finding.source_loc, finding.file]) {
        const relative = String(raw || '').replace(/\\/g,'/').replace(/:\d+(?:-\d+)?(?::\d+)?$/,'').replace(/^\.\//,'');
        if (relative && !relative.startsWith('/') && absolute.endsWith('/' + relative)) { root = absolute.slice(0, -relative.length - 1); break; }
      }
      if (root) break;
    }
    this.inferredRootCache = {report: this.currentReportId, root};
    return root;
  },
  displayPath(path) {
    const value = String(path || '').replace(/\\/g,'/');
    if (!value) return '';
    const root = this.projectRootPath();
    const isWindows = /^[A-Za-z]:|^\/\//.test(root);
    const base = isWindows ? root.toLowerCase() : root;
    const file = isWindows ? value.toLowerCase() : value;
    if (base && file === base) return '.';
    const prefix = base === '/' ? base : base + '/';
    if (base && file.startsWith(prefix)) return value.slice(prefix.length);
    const parts = value.split('/').filter(Boolean);
    return (value.startsWith('/') || /^[A-Za-z]:\//.test(value)) && parts.length > 2 ? '…/' + parts.slice(-2).join('/') : value;
  },
  findingLine(finding) {
    const match = String(finding?.location || '').match(/:(\d+)(?:-\d+)?(?::\d+)?\s*$/);
    return match ? match[1] : String(finding?.start_line || finding?.line || '');
  },
  findingFullLocation(finding) {
    const path = this.findingModulePath?.(finding) || finding?.location || '';
    const line = this.findingLine(finding);
    return path ? this.fullDisplayPath(path) + (line && !String(path).endsWith(':' + line) ? ':' + line : '') : '';
  },
  findingShortLocation(finding) {
    const path = this.findingModulePath?.(finding) || finding?.location || '';
    if (!path) return '位置未标注';
    const line = this.findingLine(finding);
    return this.displayPath(path) + (line ? ':' + line : '');
  },
  findingBuildId(finding) { return String(finding?.acceptance?.build_context_id || finding?.build_context_id || finding?.evidence_pack?.build_context_id || ''); },
  buildVariantCount() { return new Set((this.findings || []).map(item => this.findingBuildId(item)).filter(Boolean)).size; },
  // A build tag only helps when the same source line appears in several builds.
  findingNeedsBuildTag(finding) {
    const findings = this.findings || [];
    if (this._buildTagSource !== findings) {
      const builds = new Map();
      for (const item of findings) {
        const build = this.findingBuildId(item);
        if (!build) continue;
        const key = this.findingFullLocation(item);
        if (!key) continue;
        if (!builds.has(key)) builds.set(key, new Set());
        builds.get(key).add(build);
      }
      this._buildTagSource = findings;
      this._buildTagKeys = new Set([...builds].filter(([, set]) => set.size > 1).map(([key]) => key));
    }
    return this._buildTagKeys.has(this.findingFullLocation(finding));
  },
  findingCardTitle(finding) {
    const build = this.findingBuildId(finding);
    return [this.findingFullLocation(finding), finding?.function ? '函数：' + finding.function : '', build ? '构建：' + build : ''].filter(Boolean).join('\n');
  },
  findingPosition() {
    const index = this.findingIndex, total = this.findingQueue.length;
    return index >= 0 ? `${index + 1} / ${total}` : `— / ${total}`;
  },
  async copyText(value, label = '已复制') {
    if (!value) return;
    try { await (window.ZScopeReport?.copy ? window.ZScopeReport.copy(value) : navigator.clipboard.writeText(value)); this.showToast?.(label, 'success'); }
    catch (_error) { this.showToast?.('复制失败，请手动选择文本。', 'error'); }
  },
  stepFinding(offset) {
    this.selectFindingByOffset?.(offset);
    this.$nextTick?.(() => document.querySelector('.finding-list-scroll .audit-card-active')?.scrollIntoView({block:'nearest'}));
  },
  jumpReportSection(id) { if (!id) return; this.activeReportSection = id; this.jumpReport?.(id); },
  trackReportSection(container) {
    if (!container || this._reportScrollFrame) return;
    this._reportScrollFrame = requestAnimationFrame(() => {
      this._reportScrollFrame = null;
      const top = container.getBoundingClientRect().top + 32;
      let current = this.reportToc?.[0]?.id || '';
      for (const item of (this.reportToc || [])) {
        const node = container.querySelector('#' + CSS.escape(item.id));
        if (node && node.getBoundingClientRect().top <= top) current = item.id;
      }
      this.activeReportSection = current;
    });
  },
  // Single-key review shortcuts; never fire while typing or with modifiers.
  handleWorkbenchKey(event) {
    if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
    const target = event.target;
    const typing = target && (target.isContentEditable || ['INPUT','TEXTAREA','SELECT'].includes(target.tagName));
    if (event.key === 'Escape' && this.showShortcutHelp) { this.showShortcutHelp = false; return; }
    if (event.key === 'Escape' && target?.getAttribute?.('aria-label') === '查找问题') { target.blur(); return; }
    if (typing || this.activeTab !== 'findings' || this.routeError || !this.projectReady) return;
    const actions = {
      j: () => this.stepFinding(1), k: () => this.stepFinding(-1),
      '/': () => { this._focusSearchOnKeyup = true; },
      '1': () => { this.detailSection = 'report'; }, '2': () => { this.detailSection = 'review'; }, '3': () => { this.detailSection = 'context'; },
      f: () => { this.showFindingFilters = !this.showFindingFilters; },
      '?': () => { this.showShortcutHelp = !this.showShortcutHelp; },
    };
    const action = actions[event.key];
    if (!action) return;
    event.preventDefault(); action();
  },
  // Explains why "validated" and "confirmed" counts differ in the same report.
  statusRelationText() {
    const findings = this.findings || [];
    const validated = findings.filter(item => item.validation_status === 'validated');
    const confirmed = validated.filter(item => this.acceptanceState(item) === 'confirmed').length;
    const review = findings.filter(item => item.validation_status === 'needs_review').length;
    if (!findings.length) return '';
    return `已验证 ${validated.length} 条中，${confirmed} 条可从报告复算证明，系统结论为“已确认”；其余 ${validated.length - confirmed} 条缺少可复算证明，仍为“待确认”。另有 ${review} 条需复核。`;
  },
  releaseFindingsRoute() {
    if (!this.navigationRestoring || this.activeTab !== 'findings' || !this.findingsLoading) return;
    // The abandoned route will discard its response. A later visit must be
    // able to subscribe to the in-flight read with its own navigation state.
    this.findingsRequestSeq++;
    this.findingsLoading = false;
    if (this.findingsJobId && !this.findingsRunId) this.resetFindingsSource('');
  },
  async navigate(tab) {
    if (this.routeError && tab === 'findings' && this.findingsJobId && !this.dirtyValidationFindings?.().length) {
      this.resetFindingsSource('');
    }
    if (this.navigationRestoring) {
      this.releaseFindingsRoute();
      this.navigationSequence++; this.jobRequest++;
      this.navigationRestoring = false; this.jobsLoading = false;
    }
    if (this.acceptancePending==='job') {
      this.acceptanceRequest++; this.acceptancePending = ''; this.acceptanceLoading = false;
    }
    if (!ZSCOPE_ROUTE_TABS.includes(tab)) tab = 'overview';
    if (tab === 'config' && this.semStatus?.applicable) tab = 'semantics';
    this.activeTab = tab; this.mobileNavigationOpen = false; this.routeError = '';
    const setup = this.ensureProjectSetup?.(tab);
    if (setup && ['config','semantics'].includes(tab)) {
      const sequence = this.navigationSequence;
      await setup;
      if (this.activeTab !== tab || this.navigationSequence !== sequence) return;
      if (tab === 'config' && this.semStatus?.applicable) this.activeTab = tab = 'semantics';
    }
    this.ensureAcceptance(tab);
    if (tab === 'wiki') this.loadWiki();
    if (tab === 'review_memory') this.loadMemory();
    if (tab === 'semantics') { if (!setup) this.loadSemantics(); this.semLoadQueue(); }
    this.ensureJobs?.(tab);
    if (tab === 'rules') this.loadRules();
    if (tab === 'findings' && this.acceptanceSource !== 'current') {
      this.loadAcceptance();
      const hasDrafts = this.dirtyValidationFindings?.().length || this.businessAnswersChanged?.() || (this.disposition && this.dispositionChanged?.());
      if (!hasDrafts) this.refreshData?.();
      else this.showToast?.('当前报告的未保存草稿已保留。保存后可刷新读取最新报告。','info');
    }
    if (tab === 'findings' && this.reportView !== 'with_needs_review' && this.setReportView) {
      if (this.dirtyValidationFindings?.().length) this.showToast?.('已保留当前视图的复核草稿。保存后重新进入，可查看全部待验证问题。','info');
      else this.setReportView('with_needs_review');
    } else if (['findings','warnings','stats'].includes(tab) && !this.currentReportId && !this.findingsLoading) {
      this.refreshData?.();
    }
    this.writeNavigationRoute();
  },
  navigationParams() {
    const params = new URLSearchParams({tab:this.activeTab});
    const snapshot = ['acceptance','overview','coverage'].includes(this.activeTab) && this.acceptanceSource !== 'current' ? this.acceptanceBinding : null;
    const job = snapshot || (this.activeTab === 'jobs' ? this.job : null);
    if (job?.job_id) {
      params.set('job', job.job_id); if (job.run_id) params.set('run',job.run_id);
      if (snapshot?.input_revision) params.set('input',snapshot.input_revision);
      if (snapshot?.report_id) params.set('artifact',snapshot.report_id);
    }
    const report = snapshot ? this.acceptanceReportId : this.currentReportId;
    if (report && (snapshot || this.activeTab === 'findings')) params.set('report',report);
    if (this.activeTab === 'findings') {
      if (this.findingsJobId) {
        params.set('job', this.findingsJobId);
        if (this.findingsRunId) params.set('run', this.findingsRunId);
        params.delete('report');
      }
      if (this.reportView) params.set('view',this.reportView);
      if (this.selectedFinding?.issue_id) params.set('issue',this.selectedFinding.issue_id);
      for (const [key,value] of [['q',this.filterQuery],['status',this.findingAcceptanceFilter],['file',this.findingFileFilter],['build',this.findingBuildFilter]]) if (value && value !== 'active') params.set(key,value);
    }
    if (this.activeTab === 'semantics') { for (const [key,value] of [['sid',this.semId],['sc',this.semCollection],['sq',this.semQuery],['ss',this.semFilter],['sp',this.semPage]]) if(value) params.set(key,value); }
    return params;
  },
  writeNavigationRoute() {
    if (this.navigationRestoring || this.routeError || typeof window === 'undefined' || !window.history) return;
    if (this.activeTab === 'findings' && this.findingsJobId && !this.findingsRunId) return;
    const hash = '#' + this.navigationParams();
    if (window.location.hash !== hash) window.history.pushState(null,'',hash);
  },
  linkedFinding(items, key, partial) {
    const target = !partial && key.startsWith('partial:') ? key.slice('partial:'.length) : key;
    const matches = items.filter(item => item.issue_id === target);
    if (!target || matches.length !== 1) throw new Error('该报告中无法唯一定位链接指定的问题，请重新选择。');
    return matches[0];
  },
  async restoreNavigationRoute() {
    this.releaseFindingsRoute();
    const sequence = ++this.navigationSequence;
    const params = new URLSearchParams(window.location.hash.replace(/^#/,''));
    const tab = params.get('tab') || 'overview';
    this.navigationRestoring = true; this.routeError = '';
    try {
      this.activeTab = ZSCOPE_ROUTE_TABS.includes(tab) ? tab : 'overview';
      const setup = this.ensureProjectSetup?.(this.activeTab);
      if (setup && ['config','semantics'].includes(tab)) {
        await setup;
        if (sequence !== this.navigationSequence) return;
      }
      if (!params.has('job')) this.ensureAcceptance(this.activeTab);
      this.ensureJobs?.(this.activeTab, params.has('job'));
      if (['warnings','stats'].includes(tab) && !this.currentReportId) this.refreshData?.();
      if (tab === 'rules') this.loadRules();
      if (tab === 'wiki') await this.loadWiki();
      if (tab === 'review_memory') await this.loadMemory();
      if (tab === 'semantics') await this.semRestoreRoute(params);
      if (tab === 'config' && this.semStatus?.applicable) { this.activeTab='semantics'; await this.semRestoreRoute(params); }
      if (sequence !== this.navigationSequence) return;
      this.filterQuery = params.get('q') || '';
      this.findingAcceptanceFilter = ['all','confirmed','pending','business_conditional','ruled_out'].includes(params.get('status')) ? params.get('status') : 'active';
      this.findingFileFilter = params.get('file') || ''; this.findingBuildFilter = params.get('build') || '';
      if (params.has('job') && tab !== 'findings') {
        await this.loadJob(params.get('job'));
        if (sequence !== this.navigationSequence) return;
        if (this.job?.job_id !== params.get('job') || (params.has('run') && this.job.run_id !== params.get('run'))) throw new Error('链接中的作业运行已变化，请重新选择本轮结果。');
        if (['acceptance','overview','coverage'].includes(tab)) {
          // Persisted artifact identity and inner findings report identity differ.
          if (!params.get('report') || !params.get('input') || !params.get('artifact')
            || this.job?.input_revision !== params.get('input') || this.job?.report?.report_id !== params.get('artifact')) throw new Error('链接中的报告已失效或缺少完整输入身份，请重新选择作业结果。');
          await this.openJobResult();
          if (sequence !== this.navigationSequence) return;
          if (this.acceptanceReportId !== params.get('report') || this.acceptanceSource !== params.get('job')) throw new Error(this.jobResultError || '未能恢复链接指定的报告，请重新选择结果。');
          this.activeTab = tab;
        }
      } else if (tab === 'acceptance' && params.has('report')) {
        throw new Error('历史报告链接缺少作业与运行身份，请重新选择报告。');
      }
      if (sequence !== this.navigationSequence) return;
      if (tab === 'findings') {
        const jobId = params.get('job') || '';
        if (params.has('job') && (!jobId || !params.get('run'))) {
          throw new Error('问题链接缺少作业运行身份，请重新选择本轮结果。');
        }
        if (!jobId && params.has('issue') && !params.has('report')) {
          this.selectedFinding = null; throw new Error('问题链接缺少报告身份，请重新选择问题。');
        }
        const view = ['default','with_needs_review','suppressed'].includes(params.get('view')) ? params.get('view') : 'with_needs_review';
        const sourceChanged = jobId !== (this.findingsJobId || '') ||
          (jobId && this.findingsRunId && this.findingsRunId !== params.get('run'));
        if ((sourceChanged || view !== this.reportView) && this.dirtyValidationFindings?.().length) throw new Error('当前视图有未保存复核草稿。请保存后再打开另一视图。');
        if (sourceChanged) this.resetFindingsSource(jobId);
        if ((jobId || !this.currentReportId || view !== this.reportView) && this.fetchFindingsForView) {
          if (!this.currentReportId) this.reportView = view;
          const previousFinding = params.has('issue') ? {issue_id: params.get('issue')} : null;
          const loaded = await this.fetchFindingsForView(view, {previousFinding, route:params, sequence});
          if (!loaded) {
            if (params.has('issue') || jobId) throw new Error(this.routeError || this.findingsJobError || '无法恢复问题链接，请重新选择。');
            return;
          }
        }
        if (sequence !== this.navigationSequence) return;
        if (jobId && this.findingsRunId !== params.get('run')) throw new Error('链接中的作业运行已变化，请重新选择本轮结果。');
        if (!jobId && params.has('report') && this.currentReportId !== params.get('report')) { this.selectedFinding = null; throw new Error('链接属于另一份报告，请重新选择问题；不会自动绑定当前报告。'); }
        if (params.has('issue')) {
          const finding = this.linkedFinding(this.findings, params.get('issue'), this.findingsPartial);
          if (this.selectedFinding?.issue_id !== finding.issue_id) this.selectFinding(finding, {keepMobileView: !!jobId});
          else if (!jobId) this.mobileFindingView = 'detail';
        }
      }
    } catch (error) {
      if (sequence === this.navigationSequence) {
        if (tab === 'findings') {
          this.selectedFinding = null;
          this.findingsRequestSeq++;
          this.findingsLoading = false;
        }
        this.routeError = error.message;
      }
    }
    finally { if (sequence === this.navigationSequence) this.navigationRestoring = false; }
  },
  initNavigation() {
    if (typeof window === 'undefined' || !window.location) return;
    window.addEventListener('beforeunload', event => {
      const dirty = this.dirtyValidationFindings?.().length || this.businessAnswersChanged?.()
        || Object.values(this.businessDrafts || {}).some(draft => this.businessAnswersChanged?.(draft))
        || this.dispositionChanged?.()
        || Object.values(this.dispositionDrafts || {}).some(draft => this.dispositionChanged?.(draft));
      if (dirty) { event.preventDefault(); event.returnValue = ''; }
    });
    const originalSelectFinding = this.selectFinding;
    if (originalSelectFinding) this.selectFinding = function(finding, options = {}) {
      originalSelectFinding.call(this,finding,options);
      this.activeReportSection = '';
      if (!options.keepContextMode) this.detailSection = 'report';
      if (!options.keepMobileView && (this.viewportWidth || window.innerWidth) <= 1099) this.mobileFindingView = 'detail';
    };
    // A refresh can finish after an editor input. Preserve only drafts belonging
    // to the exact same report, issue and compilation variant.
    const originalIngest = this.ingestFindingsPayload;
    if (originalIngest) this.ingestFindingsPayload = function(data, requestedView) {
      const previousReport = this.currentReportId;
      const dirtyItems = this.dirtyValidationFindings?.() || [];
      const key = item => JSON.stringify([this.findingIdentity(item),item.build_context_id || item.acceptance?.build_context_id || '']);
      const drafts = dirtyItems.length ? new Map(dirtyItems.map(item => [key(item),item])) : null;
      const result = originalIngest.call(this,data,requestedView);
      if (drafts && drafts.size && previousReport && previousReport === data.report_id) {
        for (const item of result.findings) {
          const draft = drafts.get(key(item));
          if (!draft) continue;
          item._snapshot_sync_pending = draft._snapshot_sync_pending;
          if (!draft._validation_dirty) continue;
          for (const field of ['validation_status','validation_reasoning','user_rebuttal','_validation_original_status','_validation_original_reasoning','_validation_original_rebuttal','_validation_dirty']) item[field] = draft[field];
        }
      }
      return result;
    };
    window.addEventListener('hashchange', () => this.restoreNavigationRoute());
    window.addEventListener('keydown', event => this.handleWorkbenchKey(event));
    // Focus on keyup so no engine can deliver the "/" character into the search box.
    window.addEventListener('keyup', event => {
      if (event.key !== '/' || !this._focusSearchOnKeyup) return;
      this._focusSearchOnKeyup = false;
      document.querySelector('[aria-label="查找问题"]')?.focus();
    });
    if (typeof this.$watch === 'function') {
      for (const key of ['activeTab','reportView','filterQuery','findingAcceptanceFilter','findingFileFilter','findingBuildFilter','selectedFinding','job','acceptanceReportId','acceptanceBinding']) this.$watch(key, () => this.writeNavigationRoute());
    }
    this.restoreNavigationRoute();
  }
};
