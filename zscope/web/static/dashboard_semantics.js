/* Project semantics is server-authoritative. Drafts never grant scan readiness. */
window.ZScopeSemantics = {
  semStatus: null, semError: '', semNotice: '', semBusy: false, semLoading: false, semStatusSequence: 0,
  semRows: [], semTotal: 0, semPage: 1, semQuery: '', semFilter: 'todo', semSelected: {},
  semCatalogue: null, semCatalogueQuery: '', semCatalogueKind: 'catalog', semCatalogueSequence: 0, semCatalogueLoading: false,
  semDecisionFilter:'', semPairDraft:null, semPairMessage:null,
  semKindFilter:'', semCategoryFilter:'', semRelationDrafts:{}, semRelationNotice:'',
  semConfirmation:null, semChoices:{}, semConfirmationSequence:0,
  semViews: {catalog:'主要接口',interfaces:'全部接口',resources:'已核验',recommended:'推荐配对',optional:'可选线索'},
  semDiscoveryMetrics() {
    const s=this.semStatus?.resource_summary || {};
    return [['资源类别',s.families],['自动采用接口',s.adopted],['推导包装接口',s.wrappers],['推荐配对',s.recommended],
      ['需要审阅',s.disputed],['可选线索',s.optional],['独立调用者',s.caller_coverage],['模型请求',s.requests]]
      .map(([k,v])=>[k,(v||0).toLocaleString()]);
  },
  semResourceName(group) {
    if(group.relations)return [group.name,group.custom_label||group.category_label].join(' · ');
    const domain=String(group.resource_family||'');
    const label=domain.startsWith('callback:')?'回调分配器':domain.startsWith('global:') && group.protocol==='pool'?'全局内存池':
      ({single_slot_pool:'单槽对象池',intrusive_freelist:'空闲链表池',bounded_handle_table:'整数句柄表',
        pool:'对象池',handle:'整数句柄表',allocation:'内存分配器',lifetime:'对象创建与销毁',bulk_reset:'Arena 整池重置',bulk_destroy:'Arena 整池销毁'})[group.protocol] || domain;
    const name=group.record?.split('@').pop() || (domain.includes('@')?domain.split('@').pop():
      /^(lifetime|opaque):/.test(domain)?domain.split(':')[1]:'');
    return [name,label].filter(Boolean).join(' · ');
  },
  semPairName(p) {return p.acquire+(p.kind?.startsWith('bulk_')?' → ':' ↔ ')+p.release;},
  semCoverage(row) {return '独立调用者 '+(row.caller_count||0)+(row.relations?'　共同调用者 '+(row.common_callers||0):'　成对调用者 '+(row.paired_callers||0))+'　覆盖文件 '+(row.file_count||0);},
  semWrappedName(group,api) {return api.wraps ? group.interfaces?.find(a=>a.definition_id===api.wraps)?.name || '' : '';},
  semPairReview(group,pair) {return this.semCatalogue?.reviews?.[group.id]?.[pair.id];},
  semDecisionLabel(decision) {return ({registered:'已登记 · 仅目录',ignored:'已忽略',unreviewed:'推荐 · 待核实'})[decision];},
  semSupportState(review) {
    const sup=review?.support;
    if(!sup)return {badge:'仅目录',cls:'is-catalog',roles:''};
    const roles=Object.values(sup.executable_roles||{}).filter(Boolean).join(' / ');
    if(sup.promoted && sup.promoted_stale)return {badge:'已转正式契约（待同步）',cls:'is-stale',roles};
    if(sup.promoted)return {badge:'已转正式契约',cls:'is-promoted',roles};
    const cls=sup.level==='executable'?'is-executable':sup.level==='partial_executable'?'is-partial':'is-catalog';
    return {badge:sup.label||'仅目录',cls,roles};
  },
  semSpecLabels() {return this.semCatalogue?.protocol_spec_labels || {};},
  semOwnershipText(spec) {
    const own=spec?.ownership_domain; if(!own)return '未说明';
    const base=(this.semSpecLabels().ownership_kinds||{})[own.kind] || own.kind;
    if(own.kind==='parameter') {
      const a=own.acquire_param_index??'未指定', r=own.release_param_index??'未指定';
      return `${base}（获取 arg[${a}] / 释放 arg[${r}]${own.same_instance_required?'，要求同一实例':''}）`;
    }
    if(own.kind==='global' && own.global_name) return `${base}（${own.global_name}）`;
    return own.domain_name ? `${base}（${own.domain_name}）` : base;
  },
  semCarrierText(spec) {
    const ac=spec?.acquire_carrier, rc=spec?.release_carrier;
    if(!ac || !rc)return '未说明';
    const left=ac.kind==='output_argument'?`输出参数 arg[${ac.argument_index??'未指定'}]`:'返回值';
    const right=rc.kind==='domain_only'?'整域操作（无单对象参数）':`释放参数 arg[${rc.argument_index??'未指定'}]`;
    return `${left} → ${right}`;
  },
  semSuccessText(spec) {
    const sc=spec?.success_condition; if(!sc)return '未说明';
    const base=(this.semSpecLabels().success_conditions||{})[sc.kind] || sc.kind;
    return sc.kind==='return_not_equal' && sc.invalid_value!=null ? `${base}（无效值 ${sc.invalid_value}）` : base;
  },
  semHandleText(spec) {
    const hv=spec?.handle_validity; if(!hv)return '不适用';
    const base=(this.semSpecLabels().handle_validity_kinds||{})[hv.kind] || hv.kind;
    const inv=hv.invalid_value!=null ? `（无效值 ${hv.invalid_value}）` : '';
    const err=(this.semSpecLabels().handle_close_on_error||{})[hv.close_on_error] || hv.close_on_error || '';
    return `${base}${inv}${err?' · '+err:''}`;
  },
  semReclamationText(spec) {
    const rs=spec?.reclamation_scope; if(!rs)return '未说明';
    const scope=(this.semSpecLabels().reclamation_scopes||{})[rs.kind] || rs.kind;
    const sem=(this.semSpecLabels().release_semantics||{})[spec.release_semantics] || spec.release_semantics || '';
    const flags=[rs.retains_container?'保留容器':'销毁容器',rs.invalidates_borrowed_pointers?'借出指针失效':''].filter(Boolean).join('、');
    return `${scope}（${flags}）${sem?' · '+sem:''}`;
  },
  semBlockingGaps(review) {return (review?.support?.missing_capabilities||[]).filter(m=>m.blocking);},
  semLimitedGaps(review) {return (review?.support?.missing_capabilities||[]).filter(m=>!m.blocking);},
  semEndpointTag(endpoint) {return ({pair:'整对协议',acquire:'获取接口',release:'释放接口',member:'接口'})[endpoint] || endpoint;},
  semPairHint(protocol) {
    return ({pool:'可补充所属池、对象归还范围和例外',handle:'可补充句柄所属管理表、无效值和关闭约定',
      callback:'可补充回调所属分配器和上下文',bulk_reset:'可补充整池重置的范围和例外',
      bulk_destroy:'可补充整池销毁的范围和例外'})[protocol]||'可补充资源归属、适用范围和例外';
  },
  semCardState(group) {
    if(group.relations) {
      const rows=group.relations.map(r=>this.semRelationDrafts[r.id]).filter(Boolean);
      const promoted=rows.filter(r=>r.support?.promoted).length;
      if(rows.length && promoted===rows.length)return '已转正式契约';
      if(promoted>0)return '部分已转契约';
      const decisions=rows.map(r=>r.decision);
      if(decisions.length && decisions.every(d=>d==='registered'))return '已登记 · 仅目录';
      if(decisions.length && decisions.every(d=>d==='ignored'))return '已忽略';
      if(decisions.some(d=>d && d!=='unreviewed'))return '部分已处理';
      return group.status==='suggestion'?'可选线索':'接口说明 · 仅目录';
    }
    if(group.status!=='recommended')return this.semCatalogue?.kind==='optional'?'可选线索':'已核验';
    const rows=Object.values(this.semCatalogue?.reviews?.[group.id]||{});
    const promoted=rows.filter(r=>r.support?.promoted).length;
    if(rows.length && promoted===rows.length)return '已转正式契约';
    if(promoted>0)return '部分已转契约';
    const states=rows.map(r=>r.decision);
    if(states.some(d=>d!==states[0]))return states.includes('unreviewed')?'部分已处理':'已处理';
    return this.semDecisionLabel(states[0]||'unreviewed');
  },
  semEditPair(row) {
    this.semPairMessage=null;
    const spec=JSON.parse(JSON.stringify(row.protocol_spec || {}));
    this.semPairDraft={key:row.key,protocol:row.protocol,condition:row.condition,note:row.note,protocol_spec:spec};
  },
  semSyncDraftProtocol() {
    const d=this.semPairDraft; if(!d?.protocol_spec)return;
    const s=d.protocol_spec, p=d.protocol;
    if(p==='bulk_reset') {
      s.release_semantics='bulk_reset';
      s.reclamation_scope={kind:'all_domain_allocations',retains_container:true,invalidates_borrowed_pointers:true};
      s.release_carrier={kind:'domain_only',argument_index:null};
      s.handle_validity={kind:'none',invalid_value:null,close_on_error:'consumes'};
    } else if(p==='bulk_destroy') {
      s.release_semantics='bulk_destroy';
      s.reclamation_scope={kind:'all_domain_allocations',retains_container:false,invalidates_borrowed_pointers:true};
      s.release_carrier={kind:'domain_only',argument_index:null};
      s.handle_validity={kind:'none',invalid_value:null,close_on_error:'consumes'};
    } else if(p==='handle') {
      s.release_semantics='close_handle';
      s.reclamation_scope={kind:'single_object',retains_container:true,invalidates_borrowed_pointers:false};
      if(s.release_carrier.kind==='domain_only')s.release_carrier={kind:'argument',argument_index:0};
      if(s.handle_validity.kind==='none')s.handle_validity={kind:'nonnegative',invalid_value:-1,close_on_error:'unknown'};
      if(s.success_condition.kind==='return_non_null')s.success_condition={kind:'return_nonnegative',invalid_value:-1};
    } else if(p==='custom') {
      s.release_semantics='custom';
      s.reclamation_scope={kind:'unknown',retains_container:true,invalidates_borrowed_pointers:false};
      s.handle_validity={kind:'none',invalid_value:null,close_on_error:'consumes'};
    } else {
      s.release_semantics='free_single';
      s.reclamation_scope={kind:'single_object',retains_container:p==='pool'||p==='callback',invalidates_borrowed_pointers:true};
      if(s.release_carrier.kind==='domain_only')s.release_carrier={kind:'argument',argument_index:0};
      s.handle_validity={kind:'none',invalid_value:null,close_on_error:'consumes'};
      if(s.success_condition.kind==='custom')s.success_condition={kind:'return_non_null',invalid_value:null};
    }
  },
  semCleanInt(value) {
    if(value==='' || value===null || value===undefined)return null;
    const n=Number(value);
    return Number.isInteger(n)?n:value;
  },
  semCleanProtocolSpec(raw) {
    if(!raw)return undefined;
    const s=JSON.parse(JSON.stringify(raw));
    if(s.ownership_domain) {
      s.ownership_domain.acquire_param_index=this.semCleanInt(s.ownership_domain.acquire_param_index);
      s.ownership_domain.release_param_index=this.semCleanInt(s.ownership_domain.release_param_index);
      s.ownership_domain.domain_name=String(s.ownership_domain.domain_name||'');
      s.ownership_domain.global_name=String(s.ownership_domain.global_name||'');
      s.ownership_domain.same_instance_required=!!s.ownership_domain.same_instance_required;
    }
    if(s.acquire_carrier)s.acquire_carrier.argument_index=this.semCleanInt(s.acquire_carrier.argument_index);
    if(s.release_carrier)s.release_carrier.argument_index=this.semCleanInt(s.release_carrier.argument_index);
    if(s.success_condition)s.success_condition.invalid_value=this.semCleanInt(s.success_condition.invalid_value);
    if(s.handle_validity)s.handle_validity.invalid_value=this.semCleanInt(s.handle_validity.invalid_value);
    if(s.reclamation_scope) {
      s.reclamation_scope.retains_container=!!s.reclamation_scope.retains_container;
      s.reclamation_scope.invalidates_borrowed_pointers=!!s.reclamation_scope.invalidates_borrowed_pointers;
    }
    return s;
  },
  async semSavePair(row,decision,edits=null) {
    if(this.semBusy || this.semCatalogueLoading || !row)return;
    const catalog=this.semCatalogue;
    this.semBusy=true;this.semError='';this.semPairMessage=null;
    try {
      const item={key:row.key,row_version:row.row_version,decision};
      if(edits)Object.assign(item,{protocol:edits.protocol,condition:edits.condition,note:edits.note,protocol_spec:this.semCleanProtocolSpec(edits.protocol_spec)});
      const result=await this.semFetch('/recommendations',{version:catalog.version,evidence_version:catalog.evidence_version,items:[item]});
      if(!result.saved || catalog!==this.semCatalogue)return;
      this.semPairDraft=null;
      const message=result.unchanged?.length?'登记内容没有变化。':({registered:'已登记到接口目录，扫描契约未变。',ignored:'已忽略该配对。',unreviewed:'已撤销决定。'})[decision];
      this.semPairMessage={key:row.key,message};
      if(this.semDecisionFilter)this.semNotice=message;
      await this.semBrowse(catalog.kind,catalog.page);
    }catch(error){this.semPairMessage={key:row.key,message:error.message,error:true};}
    finally{this.semBusy=false;}
  },
  async semPromotePair(row,action='promote',edits=null) {
    if(this.semBusy || this.semCatalogueLoading || !row)return;
    const catalog=this.semCatalogue;
    this.semBusy=true;this.semError='';this.semPairMessage=null;
    try {
      const item={key:row.key,row_version:row.row_version,action};
      if(edits && action==='promote')Object.assign(item,{protocol:edits.protocol,condition:edits.condition,note:edits.note,protocol_spec:this.semCleanProtocolSpec(edits.protocol_spec)});
      const result=await this.semFetch('/recommendations/promote',{version:catalog.version,evidence_version:catalog.evidence_version,items:[item]});
      if(!result.saved || catalog!==this.semCatalogue)return;
      if(result.status) {this.semStatus=result.status;this.clearPreparation?.();}
      this.semPairDraft=null;
      const message=result.unchanged?.length?'正式契约未发生变化。':action==='demote'?'已撤销正式契约，保留目录登记。':row.support?.promoted?'已更新正式可执行契约。':'已转为正式可执行契约，写入 zscope.semantics.yaml。';
      this.semPairMessage={key:row.key,message};
      if(this.semDecisionFilter)this.semNotice=message;
      await this.semLoadQueue(true);
      await this.semBrowse(catalog.kind,catalog.page);
    }catch(error){this.semPairMessage={key:row.key,message:error.message,error:true};}
    finally{this.semBusy=false;}
  },
  async semPromoteRelation(draft,action='promote') {
    if(this.semBusy || this.semCatalogueLoading || !draft)return;
    const catalog=this.semCatalogue;
    this.semBusy=true;this.semError='';this.semPairMessage=null;
    try {
      const item={key:draft.key,row_version:draft.row_version,action};
      if(action==='promote')Object.assign(item,{condition:draft.condition||'',note:draft.note||''});
      const result=await this.semFetch('/recommendations/promote',{version:catalog.version,evidence_version:catalog.evidence_version,items:[item]});
      if(!result.saved || catalog!==this.semCatalogue)return;
      if(result.status) {this.semStatus=result.status;this.clearPreparation?.();}
      const message=result.unchanged?.length?'正式契约未发生变化。':action==='demote'?'已撤销正式契约，保留目录登记。':draft.support?.promoted?'已更新正式可执行契约。':'已转为正式可执行契约，写入 zscope.semantics.yaml。';
      this.semPairMessage={key:draft.key,message};
      await this.semLoadQueue(true);
      await this.semBrowse(catalog.kind,catalog.page);
    }catch(error){this.semPairMessage={key:draft.key,message:error.message,error:true};}
    finally{this.semBusy=false;}
  },
  async semOpenConfirmation(id) {
    const seq=++this.semConfirmationSequence;
    this.semConfirmation=null;this.semChoices={};
    if(!id)return;
    try {
      const data=await this.semFetch('/confirmation?'+new URLSearchParams({review_id:id}));
      if(seq===this.semConfirmationSequence)this.semConfirmation=data;
    }catch(error){if(seq===this.semConfirmationSequence)this.semError=error.message;}
  },
  async semDecideConfirmation(cancel=false) {
    const current=this.semConfirmation;
    if(this.semBusy || current?.state!=='pending')return;
    const selected=cancel?[]:current.options.filter(opt=>this.semChoices[opt.id]===true).map(opt=>opt.id);
    if(!cancel && !selected.length)return;
    this.semBusy=true;this.semError='';
    try {
      const receipt=await this.semFetch('/confirmation',{review_id:current.review_id,selected});
      if(current!==this.semConfirmation)return;
      this.semConfirmation=receipt;this.semChoices={};
      if(receipt.saved){
        this.clearPreparation?.();
        await this.loadSemantics();await this.semLoadQueue(true);
        if(receipt.scope==='catalog_only' || receipt.scope==='executable_contract')await this.semBrowse(this.semCatalogueKind||'recommended');
      }
    }catch(error){this.semError=error.message;}
    finally{this.semBusy=false;}
  },
  semResourceReason(reason) {
    return ({internal_root_use:'只在内部使用基础接口',name_only:'只有名称线索',pool_address_and_state:'返回池内地址且改变状态',
      public_root_effect:'基础操作影响调用者',public_callee_effect:'下层调用影响调用者',shared_head_and_return:'变更共享链表并返回元素',
      pool_object_return:'将对象写回池',handle_table_transition:'疑似句柄表状态变化',slot_address_and_state:'检查槽位地址并改变状态',
      pool_helper_result:'修改池状态的调用链并返回对象',pool_helper_argument:'接收外部对象并调用池管理函数',
      observed_pair:'同一调用者传递对象与所属池',shared_storage_return:'返回共享存储地址并修改状态',
      paired_callbacks:'同一回调表中的申请与释放线索',resource_group:'同组接口分析',unverified_group:'配对尚未核实',
      non_resource_operation:'其他接口的确定性结果',reviewed_interface:'保留人工决定',
      native_contract_retained:'已保留原生语义',unverified_interface:'尚未核验的接口',packet_budget_exceeded:'源码超出单次请求范围'})[reason] || reason;
  },
  semSelectedRelations() {
    return Object.values(this.semRelationDrafts).filter(r=>r.checked);
  },
  async semSaveRelations() {
    const listing=this.semCatalogue;
    const items=this.semSelectedRelations().map(r=>{
      const item={key:r.key,row_version:r.row_version,decision:r.next};
      if(r.next!=='unreviewed') {
        Object.assign(item,{condition:r.condition,note:r.note});
        if(r.category==='custom' && r.next==='registered')item.custom_label=r.custom_label;
      }
      return item;
    });
    if(!items.length||this.semBusy||this.semCatalogueLoading)return;
    this.semBusy=true;this.semRelationNotice='';this.semError='';
    try{
      const saved=await this.semFetch('/recommendations',{version:listing.version,evidence_version:listing.evidence_version,items});
      if(this.semCatalogue!==listing||!saved.saved)return;
      await this.semBrowse(listing.kind,listing.page);
      this.semRelationNotice='已保存 '+saved.count+' 条目录决定，正式契约未变。';
    }catch(error){this.semError=error.message;}
    finally{this.semBusy=false;}
  },
  semDocEntries(group) {
    const members=group.relations?group.interfaces:this.semCatalogue?.directory_details?.[group.id]?.public_entries||[];
    const docs=members.flatMap(m=>[m,...(m.aliases||[]).map(alias=>({...alias,implementation:m.name}))]);
    const query=this.semCatalogueQuery.trim().toLowerCase();
    const primary=new Set(group.relations?.[0]?.member_ids||[]);
    const score=doc=>Number(query && doc.name.toLowerCase().includes(query) || false)*4
      +Number(doc.entry_kind===this.semKindFilter)*2+Number(primary.has(doc.definition_id));
    return docs.sort((a,b)=>score(b)-score(a));
  },
  semExtraArgs(doc) {
    return (doc.added_arguments||[]).map(a=>'第 '+a.position+' 项 '+a.text).join('、');
  },
  semBuildText(key) {
    const build=this.semCatalogue?.directory_builds?.[key];
    return [build?.source,...(build?.switches||[]),key].filter(Boolean).join(' · ');
  },
  async semBrowse(kind,page=1) {
    const seq=++this.semCatalogueSequence;this.semCatalogueLoading=true;this.semCatalogueKind=kind;
    if(kind!=='recommended' && kind!=='interfaces')this.semDecisionFilter='';
    this.semRelationNotice='';
    try {
      const params=new URLSearchParams({state:kind,page,q:this.semCatalogueQuery});
      if(this.semCategoryFilter)params.set('category',this.semCategoryFilter);
      if(this.semKindFilter)params.set('kind',this.semKindFilter);
      if(this.semDecisionFilter)params.set('decision',this.semDecisionFilter);
      const data=await this.semLatestRead('semCatalogueSequence',seq,'/entries?'+params);
      if(seq!==this.semCatalogueSequence)return;
      if(data.evidence_version!==this.semStatus?.evidence_version)throw new Error('发现证据已变化，请刷新状态。');
      if(page>1 && page>Math.ceil(data.total/30))return this.semBrowse(kind,Math.max(1,Math.ceil(data.total/30)));
      this.semApplyCatalogue(data,kind);
    } catch(error) {if(seq===this.semCatalogueSequence)this.semError=error.message;}
    finally {if(seq===this.semCatalogueSequence)this.semCatalogueLoading=false;}
  },
  semApplyCatalogue(data,kind) {
    const reviews={};
    for(const record of data.pair_reviews||[])(reviews[record.group_id]??={})[record.pair_id]=record;
    const drafts={};
    const groups=new Map(data.rows.map(group=>[group.id,group]));
    for(const r of data.relation_reviews||[]) {
      const group=groups.get(r.group_id);
      drafts[r.relation_id]={...r,checked:false,next:'registered',custom_label:r.custom_label||group?.custom_label||group?.suggested_category||''};
    }
    this.semRelationDrafts=drafts;
    this.semCatalogueKind=kind;
    this.semCatalogue={...data,reviews,kind};this.semPairDraft=null;
  },
  semRefreshCatalogue(force=false) {
    if(this.activeTab!=='semantics' || !this.semStatus?.discovery_current || this.semStatus?.resource_summary?.functions==null)return;
    if(this.semCatalogue?.evidence_version!==this.semStatus.evidence_version) {
      this.semCatalogueQuery='';this.semCategoryFilter='';this.semKindFilter='';this.semBrowse('catalog');
    } else if(force) {
      this.semPairMessage=null;this.semBrowse(this.semCatalogue.kind,this.semCatalogue.page);
    }
  },
  semEntry: null, semEntryContent: '', semEntryDirty: false, semEntrySequence: 0, semQueueSequence: 0,
  semEntryLoading: false, semEvidenceLoading: false, semQueueLoading: false, semChecking: null, semOpening: null,
  semSymbolSequence: 0, semSymbolsLoading: false,
  semId: '', semCollection: 'interfaces', semMobileDetail: false, semReason: '', semCondition: 'always',
  semAdvanced: false, semAdvancedContent: '', semAdvancedBase: null, semAdvancedDirty: false, semAdvancedLoading: false, semAdvancedRequest: 0,
  semDrafts: {}, semTask: null, semEvents: [], semCursor: 0, semTimer: null, semBatch: null,
  semAdding: false, semSymbols: [], semSymbolQuery: '', semSymbolPage: 1, semSymbolTotal: 0, semInventory: null,
  semPrimitive: {symbol_id:'', role:'allocator', lock_mode:'exclusive', carrier:'return', argument:0, dereference:0, members:'', resource_family:'malloc', pairs:'', condition:'always'},
  semWorkbook: 'user_config.xlsx', semMigrationReport: null,
  semStageLabel(stage) { return ({checking:'正在核对发现结果',missing:'创建语义文档',undeclared:'声明项目原语',needs_discovery:'需要自动发现',needs_rediscovery:'输入已变化 · 需要重新发现',discovering:'原语准备正在执行',needs_review:'等待人工审阅',ready:'扫描就绪',not_applicable:'Java · 不适用'})[stage] || '读取状态'; },
  semTaskLabel(stage) { return ({queued:'等待执行',running:'执行中',preparing_index:'准备 native 索引',native_inventory:'整理接口目录',api_directory:'编写接口与宏说明',binding_primitives:'绑定项目原语',discovering_wrappers:'发现包装接口',macros_pointers_dispatchers:'核对宏、指针和 dispatcher',model_contract_proposals:'LLM 契约提取',model_proposals_failed:'模型提案全部失败（已降级保留确定性候选）',model_review:'模型初审（仅建议）',model_unavailable:'模型不可用，保留确定性候选',merging:'校验并合并结果',completed:'已完成',failed:'执行失败',cancelled:'已取消',cancelling:'正在取消',publishing:'发布结果'})[stage] || stage; },
  semProposalProgress(task) {
    if (!task.proposal_progress) return '';
    const prefix = task.stage === 'model_contract_proposals' ? '' : 'LLM 契约提取 · ';
    return prefix + this.semTaskDetails('model_contract_proposals', task.proposal_progress);
  },
  semTaskDetails(stage, details) {
    if(stage==='api_directory' && details?.remaining!=null)return '已整理 '+details.completed+'/'+details.eligible+' 组 · 剩余 '+details.remaining;
    if (stage === 'model_proposals_failed') return `警告：模型提案全部失败（失败 ${details?.failed ?? 0}/${details?.eligible ?? 0}，0 成功）${details?.error ? ' · ' + details.error : ''}`;
    if (stage !== 'model_contract_proposals' || details?.remaining == null) return JSON.stringify(details);
    const {completed, eligible, cache_hits, failed, remaining, circuit_open} = details;
    const succeeded = details.succeeded ?? Math.max(0, (completed || 0) - (failed || 0));
    const warn = circuit_open ? ' · 已熔断中止剩余请求' : (completed > 0 && failed === completed ? ' · 全部失败' : '');
    return `已处理 ${completed}/${eligible} · 成功 ${succeeded} · 缓存命中 ${cache_hits} · 失败 ${failed} · 剩余 ${remaining}${warn}`;
  },
  semStatusLabel(status) { return ({pending:'待确认',stale:'已失效',confirmed:'已确认',rejected:'已拒绝'})[status] || status; },
  semRole(role) { return ({allocator:'申请资源',calloc:'清零申请',deallocator:'释放资源',reallocator:'重新分配',ownership_transfer:'所有权移交',reference_retention:'引用留存',io_acquire:'获取句柄/资源',io_release:'关闭句柄/资源',lock:'加锁',unlock:'解锁',lock_init:'初始化锁',lock_destroy:'销毁锁',lock_state:'锁状态',lock_wait:'条件等待/释锁',condition_init:'初始化条件变量',condition_destroy:'销毁条件变量',condition_signal:'通知/唤醒',thread_create:'创建线程',thread_release:'等待/分离线程',callback_register:'注册回调',copy:'拷贝/填充',send_sink:'发送/写出汇点',recv_source:'接收/读取源点',format_sink:'格式化输出汇点',command_sink:'命令执行汇点',standard_operation:'标准系统操作',borrow:'借出对象',return_to_pool:'归还到池',open:'获取句柄',close:'关闭句柄',query:'查询',init:'初始化',destroy:'销毁',reset:'重置',fini:'清理',allocate:'申请内存',release:'释放内存',bulk_reset:'整池重置',bulk_destroy:'整池销毁',resize:'调整大小',get:'可能获取',put:'可能归还',forward:'包装转发'})[role] || role; },
  semPredicate(value) {
    if(!value) return '条件待明确';
    if(value.op==='true') return '每次调用';if(value.op==='false') return '不可发生';if(value.op==='unknown') return '条件未知';
    if(value.op==='all'||value.op==='any') return (value.items||[]).map(item=>this.semPredicate(item)).join(value.op==='all'?'，并且 ':'，或者 ');
    if(value.op==='not') return '不满足：'+this.semPredicate(value.item);
    const operand=v=>v?.kind==='return'?'返回值':v?.kind==='argument'?(v.address_of?'&':'')+'参数 '+v.index+(v.member_path||''):v?.kind==='literal'?(v.value===null?'空值':String(v.value)):JSON.stringify(v);
    return operand(value.left)+' '+value.operator+' '+operand(value.right);
  },
  semCases(cases) {
    const labels={applies:'产生上述效果',no_effect:'不产生效果',unknown:'效果未知'};
    return (cases || []).map(c=>this.semPredicate(c.when)+' → '+(labels[c.effect] || c.effect)).join('；') || '未设置';
  },
  semSummary(row) {
    return (row?.effects || []).map(effect => {
      const c = effect.carrier || {};
      return this.semRole(effect.role) + ' · ' + (c.root === 'return' ? '返回值' : c.root === 'argument' ? `参数 ${c.index}（从 0 计数）` : c.root) + (c.members?.length ? ' → '+c.members.join('.') : '') + (effect.resource_family ? ' · '+effect.resource_family : '');
    }).join('；') || '请审视精确目标和生效条件';
  },
  semStepDone(index) { const s=this.semStatus; return index===0 ? !!s?.configuration_ready : index===1 ? !!s?.declaration || ['needs_review','ready'].includes(s?.stage) : index===2 ? !!s?.discovery_current : index===3 ? !!s?.review_complete : !!s?.ready && !!s?.configuration_ready; },
  semDraftKey() { return 'zscope:semantics:drafts:' + window.location.origin + window.location.search; },
  semPersistDraft() {
    if (this.semEntry && this.semEntryDirty) {
      const {source,evidence,...base}=this.semEntry;
      this.semDrafts[base.collection+':'+base.row.id] = {base,content:this.semEntryContent};
    }
    try { sessionStorage.setItem(this.semDraftKey(), JSON.stringify({entries:this.semDrafts,advanced:this.semAdvancedDirty ? {content:this.semAdvancedContent,base:this.semAdvancedBase} : null})); }
    catch { this.semNotice='浏览器未能保存本地草稿，请导出后再关闭页面。'; }
  },
  semExport(value, filename='zscope-semantics-draft.yaml') {
    const url=URL.createObjectURL(new Blob([typeof value === 'string' ? value : JSON.stringify(value,null,2)],{type:'text/plain;charset=utf-8'}));
    const a=document.createElement('a'); a.href=url; a.download=filename; a.click(); URL.revokeObjectURL(url);
  },
  async semFetch(path, payload) {
    const response=await fetch('/api/semantics'+path, payload === undefined ? {} : {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    const data=await response.json(); if(!response.ok) throw new Error(data.error || `HTTP ${response.status}`); return data;
  },
  // These reads verify the evidence file. Keep only the latest query waiting
  // behind each in-flight request. Saved YAML and edits stay independent.
  semPendingReads: {},
  async semLatestRead(slot, sequence, path) {
    const prior=this.semPendingReads[slot];
    if(prior) {
      try { await prior; } catch { /* The original caller handles its error. */ }
    }
    if(this[slot]!==sequence)return;
    const pending=this.semFetch(path);
    this.semPendingReads[slot]=pending;
    try { return await pending; }
    finally { if(this.semPendingReads[slot]===pending)delete this.semPendingReads[slot]; }
  },
  initSemantics() {
    try { const saved=JSON.parse(sessionStorage.getItem(this.semDraftKey()) || '{}'); this.semDrafts=saved.entries || {}; if(saved.advanced) {this.semAdvancedContent=saved.advanced.content;this.semAdvancedBase=saved.advanced.base;this.semAdvancedDirty=true;} } catch {}
    window.addEventListener('beforeunload', event=>{ if(this.semEntryDirty || this.semAdvancedDirty || Object.keys(this.semDrafts).length) { this.semPersistDraft(); event.preventDefault(); event.returnValue=''; } });
  },
  semProgressLabel() {
    const p=this.reportProgress?.semantics;
    if(p?.stage==='decode' && p.total) return '读取发现证据 '+Math.floor(p.processed/1048576)+' / '+Math.ceil(p.total/1048576)+' MiB';
    if(p?.stage==='contexts') return '核对编译实例 '+p.processed+' / '+p.total;
    return ({digest:'核对证据摘要',inputs:'核对源码和构建配置',review:'核对审阅状态与接口目录'})[p?.stage] || '核对源码和发现证据';
  },
  openSemantics() {
    if(this.semOpening)return this.semOpening;
    if(this.semLoading && this.semStatus?.stage==='checking')return Promise.resolve();
    this.semOpening=this.semReadSummary().finally(()=>{this.semOpening=null;});
    return this.semOpening;
  },
  async semReadSummary() {
    const seq=++this.semStatusSequence;
    this.semLoading=true; this.semError='';
    try {
      const saved=await this.semFetch('?view=summary');
      if(seq!==this.semStatusSequence)return;
      this.semStatus=saved;
      if(saved.stage==='checking') {
        // Route restoration and the review list only require the saved YAML.
        this.semChecking=this.loadSemantics();
      } else if(saved.active_task) this.semWatchTask(saved.active_task.id);
    } catch(error) { if(seq===this.semStatusSequence)this.semError=error.message; }
    finally { if(seq===this.semStatusSequence)this.semLoading=false; }
  },
  async loadSemantics(force=false) {
    const seq=++this.semStatusSequence;
    const catalogSeq=this.semCatalogueSequence;
    const initial=!this.semCatalogue || this.semCatalogue.evidence_version!==this.semStatus?.evidence_version;
    this.semLoading=true;
    try {
      const request=this.semFetch(initial?'?view=dashboard':'?view=checked');
      const {catalog,catalog_error,...status}=await (this.trackReportRead?.(request) || request);
      if(seq!==this.semStatusSequence)return;
      const changed=this.semStatus?.version!==status.version;
      this.semStatus=status;
      if(changed)this.clearPreparation?.();
      if(catalog_error)this.semError=catalog_error;
      else if(catalog && catalogSeq===this.semCatalogueSequence) {
        this.semCatalogueQuery='';this.semCategoryFilter='';this.semKindFilter='';this.semDecisionFilter='';
        this.semApplyCatalogue(catalog,'catalog');
      } else if(catalogSeq===this.semCatalogueSequence)this.semRefreshCatalogue(force);
      if(changed && this.activeTab==='semantics')void this.semLoadQueue(true);
      if(status.active_task)this.semWatchTask(status.active_task.id);
    } catch(error) { if(seq===this.semStatusSequence)this.semError=error.message; }
    finally { if(seq===this.semStatusSequence)this.semLoading=false; }
  },
  async semAction(path, extra={}) {
    this.semBusy=true; this.semError=''; this.semNotice='';
    try { const data=await this.semFetch('/'+path,{version:this.semStatus?.version,evidence_version:this.semStatus?.evidence_version || '',...extra});
      if(data.applicable !== undefined) {
        this.semStatusSequence++;this.semLoading=false;this.semStatus=data;
        this.clearPreparation?.();
      }
      if(data.migration_report) this.semMigrationReport=data.migration_report;
      if(data.task) this.semWatchTask(data.task.id);
      await this.semLoadQueue(); return data;
    } catch(error) {this.semError=error.message;return null;}
    finally {this.semBusy=false;}
  },
  async semLoadQueue(restore=false) {
    if(!this.semStatus?.applicable || this.semStatus.stage==='missing') return;
    const sequence=++this.semQueueSequence;
    this.semQueueLoading=true;
    try { const data=await this.semFetch('/entries?'+new URLSearchParams({view:'queue',page:this.semPage,state:this.semFilter,q:this.semQuery}));
      if(sequence!==this.semQueueSequence) return;
      this.semRows=data.rows;this.semTotal=data.total;this.semSelected={};this.semBatch=null;
      if(!restore) this.writeNavigationRoute?.();
    } catch(error){if(sequence===this.semQueueSequence)this.semError=error.message;}
    finally {if(sequence===this.semQueueSequence)this.semQueueLoading=false;}
  },
  async semOpenEntry(row, restore=false) {
    this.semPersistDraft(); const sequence=++this.semEntrySequence; this.semError='';
    this.semId=row.id;this.semCollection=row.collection;this.semMobileDetail=true;
    this.semEntry=null; this.semEntryLoading=true;this.semEvidenceLoading=false;
    const identity={id:row.id,collection:row.collection};
    try { const data=await this.semFetch('/entry?'+new URLSearchParams({...identity,view:'saved'}));
      if(sequence!==this.semEntrySequence) return;
      const draft=this.semDrafts[row.collection+':'+row.id];
      const stale=draft && draft.base.version!==data.version;
      this.semEntry=stale ? draft.base : data;this.semEntryContent=draft?.content ?? data.content;this.semEntryDirty=!!draft;
      this.semReason='';
      if(stale) this.semError='本地草稿基于旧版本。请导出草稿，载入当前条目后比较；不会自动覆盖。';
      else if(data.evidence_pending) void this.semLoadEntryEvidence(sequence, identity, data);
      if(!restore) this.writeNavigationRoute?.();
    }catch(error){if(sequence===this.semEntrySequence)this.semError=error.message;}
    finally {if(sequence===this.semEntrySequence)this.semEntryLoading=false;}
  },
  async semLoadEntryEvidence(sequence, identity, base) {
    this.semEvidenceLoading=true;
    try {
      // Rapid selection during a cold check should only read the final row.
      if(this.semStatus?.stage==='checking') await this.semChecking;
      if(sequence!==this.semEntrySequence)return;
      const data=await this.semLatestRead('semEntrySequence',sequence,'/entry?'+new URLSearchParams({...identity,view:'evidence'}));
      if(sequence!==this.semEntrySequence)return;
      if(data.version!==base.version || data.row_version!==base.row_version || data.evidence_version!==base.evidence_version) {
        throw new Error('原语或发现证据已更新，请重新载入当前条目。');
      }
      this.semEntry.evidence=data.evidence;
      this.semEntry.diagnostics=data.diagnostics;
    }catch(error){if(sequence===this.semEntrySequence)this.semError=error.message;}
    finally {if(sequence===this.semEntrySequence)this.semEvidenceLoading=false;}
  },
  async semReloadEntry() {
    if(!this.semEntry) return;
    // The old draft remains downloadable until the user explicitly chooses
    // this action, and unrelated entry drafts remain untouched.
    delete this.semDrafts[this.semCollection+':'+this.semId];this.semEntryDirty=false;this.semPersistDraft();
    await this.semOpenEntry({id:this.semId,collection:this.semCollection});
  },
  semApplyCondition() {
    if(!this.semEntry || this.semEntry.collection!=='interfaces') return;
    if(this.semEntryDirty) {this.semError='请先保存或载入当前条目，再使用条件表单，避免覆盖 YAML 草稿。';return;}
    const row=JSON.parse(JSON.stringify(this.semEntry.row));
    const when=this.semCondition==='always' ? {op:'true'} : {op:'compare',left:{kind:'return'},operator:this.semCondition==='return_zero' ? '==' : '!=',right:{kind:'literal',value:this.semCondition==='return_zero' ? 0 : null}};
    row.cases=[{when,effect:'applies'}];row.status='pending';this.semEntryContent=JSON.stringify(row,null,2);this.semEntryDirty=true;this.semPersistDraft();
  },
  async semSaveEntry() {
    const entry=this.semEntry;if(!entry) return;
    const data=await this.semAction('draft',{version:entry.version,evidence_version:entry.evidence_version,row_version:entry.row_version,collection:entry.collection,id:entry.row.id,content:this.semEntryContent});
    if(data) {this.semEntryDirty=false;delete this.semDrafts[entry.collection+':'+entry.row.id];this.semPersistDraft();await this.semOpenEntry({id:entry.row.id,collection:entry.collection});this.semNotice='待审稿已保存。确认或拒绝仍需单独提交。';}
  },
  semReviewItems(decision, single=false) {
    const rows=single && this.semEntry ? [{...this.semEntry.row,collection:this.semEntry.collection,row_version:this.semEntry.row_version}] : this.semRows.filter(row=>this.semSelected[row.collection+':'+row.id]);
    return rows.map(row=>({collection:row.collection,id:row.id,row_version:row.row_version,decision,reason:this.semReason}));
  },
  async semPreviewReview(decision, single=false) {
    if(this.semEntryDirty || this.semAdvancedDirty) {this.semError='请先保存待审草稿，再预检确认。';return;}
    this.semBusy=true;this.semError='';this.semBatch=null;
    const items=this.semReviewItems(decision,single);
    const base=single ? this.semEntry : this.semStatus;
    try { const payload={version:base.version,evidence_version:base.evidence_version || '',items};
      const result=await this.semFetch('/review',{...payload,preview:true});this.semBatch={...result,payload};
    }catch(error){this.semError=error.message;}finally{this.semBusy=false;}
  },
  async semCommitReview() {
    if(!this.semBatch) return;
    const data=await this.semAction('review',this.semBatch.payload);
    if(data) {
      this.semBatch=null;
      if(this.semEntry) await this.semOpenEntry({id:this.semId,collection:this.semCollection});
      this.semNotice=data.ready?'审阅决定已保存，项目原语已就绪。':data.can_complete?'审阅决定已保存，请确认本轮审阅摘要。':'审阅决定已保存。';
    }
  },
  async semNextEntry() { const index=this.semRows.findIndex(row=>row.id===this.semId && row.collection===this.semCollection);const next=this.semRows[index+1] || this.semRows[0];if(next) await this.semOpenEntry(next); },
  async semOpenAdvanced() {
    this.semAdvanced=true;if(this.semAdvancedDirty) return;
    const sequence=++this.semAdvancedRequest;this.semAdvancedLoading=true;
    try{const data=await this.semFetch('/document');if(sequence!==this.semAdvancedRequest || this.semAdvancedDirty) return;this.semAdvancedBase=data;this.semAdvancedContent=data.content;}catch(error){this.semError=error.message;}
    finally{if(sequence===this.semAdvancedRequest)this.semAdvancedLoading=false;}
  },
  async semSaveAdvanced(validate=false) {
    if(!this.semAdvancedBase) return;
    const data=await this.semAction(validate?'validate':'save',{...this.semAdvancedBase,content:this.semAdvancedContent});
    if(data) {if(!validate){this.semAdvancedDirty=false;this.semPersistDraft();await this.semOpenAdvanced();}this.semNotice=validate?'正式契约校验通过，尚未保存。':'语义文档已保存；受影响条目仍需发现或审阅。';}
  },
  async semFindSymbols() {
    const sequence=++this.semSymbolSequence;
    this.semError='';this.semSymbolsLoading=true;
    try {
      const data=await this.semLatestRead('semSymbolSequence',sequence,'/symbols?'+new URLSearchParams({q:this.semSymbolQuery,page:this.semSymbolPage}));
      if(sequence!==this.semSymbolSequence)return;
      this.semInventory=data;this.semSymbols=data.symbols;this.semSymbolTotal=data.total;
    }catch(error){if(sequence===this.semSymbolSequence)this.semError=error.message;}
    finally {if(sequence===this.semSymbolSequence)this.semSymbolsLoading=false;}
  },
  async semAddPrimitive() {
    const payload={...this.semPrimitive,inventory_version:this.semInventory?.version};
    if(payload.role!=='lock')delete payload.lock_mode;
    const data=await this.semAction('primitive',payload);
    if(data){this.semAdding=false;this.semFilter='all';await this.semLoadQueue();this.semNotice='原语声明已保存。请执行自动发现以绑定 native 身份。';}
  },
  async semStartTask(mode) {
    if(this.semEntryDirty || this.semAdvancedDirty) {this.semError='有未发布的草稿。请先保存，再按已保存的声明执行任务。';return;}
    await this.semAction('tasks',{mode,request_id:this.workbenchId()});
  },
  async semWatchTask(id) {
    if(this.semTask?.id!==id){this.semCursor=0;this.semEvents=[];}
    clearTimeout(this.semTimer);
    try{const data=await this.semFetch('/task?'+new URLSearchParams({id,cursor:this.semCursor}));this.semTask=data.task;this.semCursor=data.cursor;this.semEvents=[...this.semEvents,...data.events].slice(-100);
      if(['queued','running','publishing','cancelling'].includes(data.task.status)) this.semTimer=setTimeout(()=>this.semWatchTask(id),2000);
      else {await this.loadSemantics();await this.semLoadQueue();if(data.task.mode==='inventory') await this.semFindSymbols();}
    }catch(error){this.semError=error.message;}
  },
  async semRestoreRoute(params) {
    const sequence=this.navigationSequence;
    this.semQuery=params.get('sq') || '';this.semFilter=params.get('ss') || 'todo';this.semPage=Math.max(1,Number(params.get('sp'))||1);
    await this.semOpenConfirmation(params.get('review'));
    if(sequence!==this.navigationSequence || !this.semStatus) return;
    await this.semLoadQueue(true);
    if(sequence!==this.navigationSequence) return;
    if(params.get('sid')) await this.semOpenEntry({id:params.get('sid'),collection:params.get('sc') || 'interfaces'},true);
    if(sequence===this.navigationSequence && params.get('st')) await this.semWatchTask(params.get('st'));
  },
};
