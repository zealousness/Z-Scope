/* Public v3 document editing. Keep original values until a field is edited. */
window.ZScopeConfigEditor = {
  configRequest: 0, configEditRevision: 0, configLoading: false, configSaving: false, savedConfigPath: '',
  configError: '', configExecutionError: '', v3Form: null, v3InitialForm: null, cppPreset: 'fast',
  modelNumberFields: ['max_tokens', 'context_window', 'timeout', 'max_retries', 'base_url_rate_limit_per_minute', 'base_url_max_concurrent_requests'],
  modelBooleanFields: ['retry_until_available', 'supports_structured_output', 'supports_vision'],
  llmProfileRoles: ['modeling', 'analysis', 'validation', 'wiki_compiler', 'review_memory'],
  cloneConfig(value) { return JSON.parse(JSON.stringify(value)); },
  configLines(value) { return Array.isArray(value) ? value.join('\n') : String(value ?? ''); },
  parseConfigLines(value) { return String(value).split(/\r?\n/).map(item => item.trim()).filter(Boolean); },
  markConfigDirty() {
    this.configDirty = true; this.configEditRevision++;
    this.clearPreparation();
  },
  clearPreparation() {
    this.preparationRequest++; this.preparation = null;
    this.preparationLoading = false; this.preparationError = '';
  },
  async loadPreparation() {
    if (this.configDirty || this.configSaving || this.configLoading) return;
    const request = ++this.preparationRequest;
    this.preparationLoading = true; this.preparationError = ''; this.preparation = null;
    try {
      const data = await this.workbenchFetch('/api/scan/prepare', {}, 120000);
      if (request === this.preparationRequest && !this.configDirty) {
        this.preparation = data; this.restoreJobCommand();
      }
    } catch (error) {
      if (request === this.preparationRequest) this.preparationError = error.message || '准备检查失败，请检查配置。';
    } finally { if (request === this.preparationRequest) this.preparationLoading = false; }
  },
  async loadStructuredConfig({discard = false} = {}) {
    if (this.configSaving || (this.configDirty && !discard)) return;
    const request = ++this.configRequest;
    const revision = this.configEditRevision;
    this.clearPreparation(); this.configLoading = true; this.configError = '';
    this.structuredConfigStatus = '加载中…';
    try {
      const data = await this.workbenchFetch('/api/config/structured');
      if (request !== this.configRequest || revision !== this.configEditRevision) return;
      this.savedConfigPath = data.config_path || '';
      const cfg = data.config;
      if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg) || !Object.keys(cfg).length) {
        if (this.configDirty) throw new Error('未找到配置文件，当前草稿已保留。请检查配置文件后重新载入。');
        this.structuredConfigAvailable = false; this.structuredConfigStatus = '未找到配置文件';
        return;
      }
      if (cfg.config_version !== 3) throw new Error('仅支持 config_version: 3，请先使用 zscope-config migrate 显式迁移旧配置。');
      this.structuredConfig = this.cloneConfig(cfg);
      this.populateConfigForm(cfg); this.structuredConfigAvailable = true;
      this.configDirty = false; this.structuredConfigStatus = data.execution_error ? '配置已载入，执行条件尚未就绪' : '配置已载入';
      this.configExecutionError = data.execution_error || '';
    } catch (error) {
      if (request === this.configRequest) {
        if (!this.configDirty) this.structuredConfigAvailable = false;
        this.configError = error.message;
        this.structuredConfigStatus = this.configDirty ? '加载失败，草稿已保留' : '配置加载失败，可重新载入';
      }
    } finally {
      if (request === this.configRequest) {
        this.configLoading = false;
        if (revision === this.configEditRevision && !this.configDirty
          && (!this.activeTab || ['project','prepare'].includes(this.activeTab))) await this.loadPreparation();
      }
    }
  },
  reloadStructuredConfig() {
    if (this.configSaving) return;
    if (this.configDirty && !confirm('当前项目配置有未保存修改，确定重新载入并丢弃这些修改？')) return;
    return this.loadStructuredConfig({discard: true});
  },
  async enableKnowledgeSection(section) {
    if (this.configSaving || this.configLoading) return;
    this.configSaving = true;
    try {
      const {changes} = await this.managementRequest(section + '/enable', 'POST', {});
      if (this.configDirty) {
        // Merge the server's write, including settings not exposed in the form.
        Object.assign(this.structuredConfig.project[section] ||= {}, changes);
        const draft = this.v3Form[section], initial = this.v3InitialForm[section];
        if (draft.mode === initial.mode) draft.mode = changes.mode;
        initial.mode = changes.mode;
        if (draft.mode !== initial.mode) {
          this.structuredConfigStatus = '已启用，保存时将使用草稿中另选的模式';
        }
      }
    } finally { this.configSaving = false; }
    if (!this.configDirty) await this.loadStructuredConfig();
  },
  populateV3Form(cfg) {
    const project = cfg.project || {}, scan = cfg.scan || {}, execution = cfg.execution || {};
    this.v3Form = {
      project: {language: project.language, platform: project.platform ?? 'linux_user', semantics_file: project.semantics_file || ''},
      wiki: {mode: project.wiki?.mode ?? 'off', vision_llm_ref: project.wiki?.vision_llm_ref ?? '',
        vision_max_pages_per_doc: String(project.wiki?.vision_max_pages_per_doc ?? 50)},
      review_memory: {mode: project.review_memory?.mode ?? 'off',
        auto_fold_verified_matches: String(project.review_memory?.auto_fold_verified_matches ?? true)},
      targets: (project.targets || []).map(target => ({...target, _key: this.workbenchId()})),
      scan: {
        preset: scan.preset ?? 'fast',
        focus: this.configLines(scan.focus ?? ['memory', 'resources', 'async_lifecycle']),
        reproduction: scan.reproduction ?? 'off',
        llm_profiles: {
          modeling: scan.llm_profiles?.modeling ?? '',
          analysis: scan.llm_profiles?.analysis ?? '',
          validation: scan.llm_profiles?.validation ?? '',
          wiki_compiler: scan.llm_profiles?.wiki_compiler ?? '',
          review_memory: scan.llm_profiles?.review_memory ?? '',
        },
      },
      execution: {timezone: execution.timezone ?? '', stop_at: execution.stop_at ?? '', max_workers: String(execution.max_workers ?? '')},
      profiles: Object.entries(cfg.llms || {}).map(([name, profile]) => {
        const uses_providers = Array.isArray(profile.providers);
        const providers_summary = uses_providers
          ? profile.providers.map(item => ({
              base_url: item.base_url || '',
              key_count: Array.isArray(item.api_keys) ? item.api_keys.length : (item.api_key ? 1 : 0),
              models: (item.models || []).map(m => typeof m === 'string' ? m : (m.id + (m.rate_limit_per_minute ? ` (${m.rate_limit_per_minute}/m)` : ''))).join(', '),
              rate_limit_per_minute: item.rate_limit_per_minute ?? null,
              max_concurrent_requests: item.max_concurrent_requests ?? null,
            }))
          : [];
        const row = {
          name,
          uses_providers,
          providers_summary,
          base_urls: this.configLines(profile.base_urls),
          models: this.configLines(profile.models),
          api_key: '',
        };
        for (const field of [...this.modelNumberFields, ...this.modelBooleanFields]) row[field] = profile[field] == null ? '' : String(profile[field]);
        return row;
      }),
    };
    this.v3InitialForm = this.cloneConfig(this.v3Form);
    this.cppPreset = this.v3Form.scan.preset;
  },
  changeV3Language() {
    if (this.v3Form.project.language === 'java') {
      this.cppPreset = this.v3Form.scan.preset;
      this.v3Form.scan.preset = 'fast';
    } else {
      this.v3Form.scan.preset = this.cppPreset;
    }
    this.markConfigDirty();
  },
  addV3Target() {
    this.v3Form.targets.push({_key: this.workbenchId(), id: '', compile_commands: ''});
    this.markConfigDirty();
  },
  removeV3Target(key) {
    if (this.v3Form.targets.length <= 1) return;
    this.v3Form.targets = this.v3Form.targets.filter(target => target._key !== key);
    this.markConfigDirty();
  },
  buildV3Config() {
    const cfg = this.cloneConfig(this.structuredConfig), form = this.v3Form, initial = this.v3InitialForm;
    // Comparing with the displayed baseline preserves omitted defaults, nulls and ${VAR} references.
    const patch = (section, name, value, before, convert = value => value, optional = false) => {
      if (value === before) return;
      if (!cfg[section]) cfg[section] = {};
      if (optional && value === '') delete cfg[section][name];
      else cfg[section][name] = convert(value);
    };
    for (const name of ['language', 'platform']) patch('project', name, form.project[name], initial.project[name]);
    if (form.project.language !== initial.project.language) {
      // All v3 indexing fields are language-specific. Let the parser pick the new defaults.
      delete cfg.indexing;
      if (form.project.language === 'java' && cfg.concurrency) {
        for (const key of ['svf_workers', 'hierarchical_workers', 'fast_static_workers']) delete cfg.concurrency[key];
      }
    }
    if (form.project.language === 'java') delete cfg.project.semantics_file;
    else if (initial.project.language === 'java') cfg.project.semantics_file = form.project.semantics_file || 'zscope.semantics.yaml';
    else patch('project', 'semantics_file', form.project.semantics_file, initial.project.semantics_file, value => value || 'zscope.semantics.yaml');
    for (const section of ['wiki','review_memory']) {
      for (const [name,value] of Object.entries(form[section])) {
        if (value === initial[section][name]) continue;
        const target = cfg.project[section] ||= {};
        if (name === 'vision_llm_ref' && !value) delete target[name];
        else if (name === 'vision_max_pages_per_doc') target[name] = this.configNumber(value);
        else if (name === 'auto_fold_verified_matches') target[name] = value === 'true';
        else target[name] = value;
      }
    }
    cfg.project.targets = form.targets.map(target => {
      const {_key, ...raw} = target;
      if (form.project.language === 'java' && raw.compile_commands !== null) delete raw.compile_commands;
      return raw;
    });
    for (const name of ['preset', 'reproduction']) patch('scan', name, form.scan[name], initial.scan[name]);
    patch('scan', 'focus', form.scan.focus, initial.scan.focus, this.parseConfigLines);
    for (const role of this.llmProfileRoles) {
      const value = form.scan.llm_profiles?.[role] ?? '';
      const before = initial.scan.llm_profiles?.[role] ?? '';
      if (value === before) continue;
      if (!cfg.scan) cfg.scan = {};
      if (!cfg.scan.llm_profiles) cfg.scan.llm_profiles = {};
      if (value === '') delete cfg.scan.llm_profiles[role];
      else cfg.scan.llm_profiles[role] = value;
      if (!Object.keys(cfg.scan.llm_profiles).length) delete cfg.scan.llm_profiles;
    }
    for (const name of ['timezone', 'stop_at']) patch('execution', name, form.execution[name], initial.execution[name], undefined, true);
    patch('execution', 'max_workers', form.execution.max_workers, initial.execution.max_workers, value => this.configNumber(value), true);
    for (const profile of form.profiles) {
      const before = initial.profiles.find(item => item.name === profile.name);
      const output = cfg.llms[profile.name];
      if (!profile.uses_providers) {
        for (const name of ['base_urls', 'models']) if (profile[name] !== before[name]) output[name] = this.parseConfigLines(profile[name]);
        // Blank passwords always mean keep the saved secret/reference.
        if (profile.api_key.trim()) {
          output.api_key = profile.api_key;
          delete output.api_keys;
        }
      }
      for (const name of this.modelNumberFields) if (profile[name] !== before[name]) {
        if (profile[name] === '') delete output[name]; else output[name] = this.configNumber(profile[name]);
      }
      for (const name of this.modelBooleanFields) if (profile[name] !== before[name]) {
        if (profile[name] === '') delete output[name];
        else output[name] = profile[name] === 'true' ? true : profile[name] === 'false' ? false : profile[name];
      }
    }
    return cfg;
  },
  configNumber(value) {
    if (/\$\{[^}]+\}/.test(value)) return value;
    const number = Number(value);
    if (!Number.isFinite(number)) throw new Error('数字设置无效，请输入数值或 ${环境变量}。');
    return number;
  },
  async saveStructuredConfig() {
    if (!this.structuredConfigAvailable || this.configLoading || this.configSaving) return;
    this.configError = '';
    let config;
    try { config = this.buildStructuredConfig(); }
    catch (error) { this.configError = error.message; return; }
    const request = this.configRequest, revision = this.configEditRevision;
    const submittedForm = this.v3Form ? this.cloneConfig(this.v3Form) : null;
    this.configSaving = true; this.clearPreparation(); this.structuredConfigStatus = '保存中…';
    try {
      const data = await this.workbenchFetch('/api/config/structured', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({config}),
      });
      if (request !== this.configRequest) return;
      if (!data.success) throw new Error(data.error || '保存失败');
      this.structuredConfig = this.cloneConfig(data.config || config);
      this.configExecutionError = data.execution_error || '';
      if (revision === this.configEditRevision) {
        this.populateConfigForm(this.structuredConfig); this.configDirty = false;
        this.structuredConfigStatus = '项目配置已保存';
      } else {
        // Newer input remains a draft; compare it against the submitted version.
        if (submittedForm) {
          this.v3InitialForm = submittedForm;
          for (const profile of this.v3Form.profiles) {
            if (profile.api_key === submittedForm.profiles.find(item => item.name === profile.name)?.api_key) profile.api_key = '';
          }
        }
        this.configDirty = true; this.structuredConfigStatus = '已保存提交版本，后续修改仍未保存';
      }
      if (this.projectPickerEnabled) {
        void Promise.allSettled([this.loadWikiBadges?.(), this.loadMemorySummary?.()]);
      }
    } catch (error) {
      if (request === this.configRequest) {
        this.configDirty = true;
        this.configError = error.status === 409 ? '配置已发生冲突，草稿已保留。请核对文件后重试或重新载入。' : error.message;
        this.structuredConfigStatus = '保存未确认，草稿已保留';
      }
    } finally {
      this.configSaving = false;
      if (request === this.configRequest && !this.configDirty) {
        await this.loadPreparation(); await this.loadJobs({quiet: true});
      }
    }
  },
};
