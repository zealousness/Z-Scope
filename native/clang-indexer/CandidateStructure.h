#pragma once

// Structural witnesses are computed against this translation unit's actual AST.
class CandidateStructure {
  State &state;
  using Slot = std::pair<const ValueDecl *, const ValueDecl *>;
  struct DescriptorUse { const CallExpr *call; unsigned index; bool native; Slot slot; };
  std::map<const ValueDecl *, std::vector<DescriptorUse>> ioUses;
  std::map<const RecordDecl *, std::vector<const CallExpr *>> initializers;
  std::map<Slot, std::vector<const CallExpr *>> heapStores;
  std::map<const FunctionDecl *, std::set<std::string>> entryRoots;
  std::set<std::string> externalRoots;
  using Caller = std::pair<const FunctionDecl *, const CallExpr *>;
  std::map<const FunctionDecl *, std::vector<Caller>> callers;
  mutable std::map<const FunctionDecl *, Array> callerPrefixes;
  std::map<const ValueDecl *, std::set<Slot>> fdAliases;
  std::set<Slot> aliasedDescriptors;

  static const Expr *plain(const Expr *expr) {
    return expr ? expr->IgnoreParenCasts() : nullptr;
  }
  static const ValueDecl *decl(const Expr *expr) {
    if (auto *id = dyn_cast_or_null<DeclRefExpr>(plain(expr)))
      return cast<ValueDecl>(id->getDecl()->getCanonicalDecl());
    return nullptr;
  }
  static Slot slot(const Expr *expr) {
    if (auto *member = dyn_cast_or_null<MemberExpr>(plain(expr))) {
      auto *field = dyn_cast<FieldDecl>(member->getMemberDecl());
      if (field) return {field, decl(member->getBase())};
    }
    auto *var = dyn_cast_or_null<VarDecl>(decl(expr));
    if (var && var->hasGlobalStorage() && !var->isLocalVarDeclOrParm()) return {var, nullptr};
    return {};
  }
  static const Expr *addressed(const Expr *expr) {
    auto *op = dyn_cast_or_null<UnaryOperator>(plain(expr));
    return op && op->getOpcode() == UO_AddrOf ? op->getSubExpr() : nullptr;
  }
  std::string api(const CallExpr *call) const {
    auto *fn = call ? call->getDirectCallee() : nullptr;
    return fn && state.sm->isInSystemHeader(fn->getLocation()) ? fn->getNameAsString() : "";
  }
  static bool allocation(StringRef name) {
    return name == "malloc" || name == "calloc" || name == "realloc" || name == "aligned_alloc";
  }
  static StringRef destroyFor(StringRef name) {
    if (name == "pthread_mutex_init") return "pthread_mutex_destroy";
    if (name == "pthread_cond_init") return "pthread_cond_destroy";
    if (name == "pthread_rwlock_init") return "pthread_rwlock_destroy";
    if (name == "sem_init") return "sem_destroy";
    return "";
  }
  const CallExpr *heapOrigin(const Expr *expr) const {
    if (auto *var = dyn_cast_or_null<VarDecl>(decl(expr))) {
      const BinaryOperator *assignment = nullptr;
      auto refs = state.variableReferences.find(var->getCanonicalDecl());
      if (refs != state.variableReferences.end()) for (auto *ref : refs->second) {
        if (!state.sm->isBeforeInTranslationUnit(ref->getExprLoc(), expr->getExprLoc())) continue;
        auto parents = state.context->getParents(*ref);
        if (parents.size() != 1) return nullptr;
        if (auto *unary = parents[0].get<UnaryOperator>())
          if (unary->getOpcode() == UO_AddrOf || unary->isIncrementDecrementOp()) return nullptr;
        auto *op = parents[0].get<BinaryOperator>();
        if (!op || !op->isAssignmentOp() || plain(op->getLHS()) != ref) continue;
        if (!assignment || state.sm->isBeforeInTranslationUnit(assignment->getExprLoc(), op->getExprLoc()))
          assignment = op;
      }
      if (assignment) {
        // A conditional or unrelated assignment is insufficient provenance.
        auto node = DynTypedNode::create(*expr);
        for (;;) {
          auto parents = state.context->getParents(node);
          if (parents.size() != 1 || parents[0].get<FunctionDecl>()) return nullptr;
          if (auto *block = parents[0].get<CompoundStmt>()) {
            auto end = std::find(block->body_begin(), block->body_end(), node.get<Stmt>());
            if (std::find(block->body_begin(), end, assignment) != end) break;
          }
          node = parents[0];
        }
        expr = assignment->getRHS();
      } else expr = var->getInit();
    }
    auto *call = dyn_cast_or_null<CallExpr>(plain(expr));
    return call && call->getDirectCallee() && call->getType()->isPointerType() ? call : nullptr;
  }
  // Only exclude an object while its fresh allocation is still private. A
  // published alias, pointer reload or call that can initialize it keeps the lead.
  bool privateAllocation(const Expr *expr, const Stmt *terminal, unsigned depth = 0) const {
    if (depth > 4) return false;
    if (auto *var = dyn_cast_or_null<VarDecl>(decl(expr))) {
      if (!var->hasLocalStorage() || isa<ParmVarDecl>(var)) return false;
      auto refs = state.variableReferences.find(var->getCanonicalDecl());
      if (refs == state.variableReferences.end()) return false;
      unsigned bindings = var->hasInit() ? 1 : 0;
      for (auto *ref : refs->second) {
        if (ref->isNonOdrUse() == NOUR_Unevaluated) continue;
        auto node = DynTypedNode::create(*ref);
        for (;;) {
          auto parents = state.context->getParents(node);
          if (parents.size() != 1) return false;
          auto *child = node.get<Stmt>();
          node = parents[0];
          auto *parent = node.get<Stmt>();
          if (parent && parent == terminal) break;
          if (auto *cast = dyn_cast_or_null<CastExpr>(parent)) {
            if (cast->getCastKind() == CK_PointerToBoolean) break;
            if (!cast->getType()->isPointerType()) return false;
            continue;
          }
          if (isa_and_nonnull<ParenExpr>(parent)) continue;
          if (auto *op = dyn_cast_or_null<BinaryOperator>(parent)) {
            if (op->isComparisonOp()) break;
            if (op->getOpcode() == BO_Assign && child == op->getLHS() && ++bindings == 1) break;
          }
          if (auto *u = dyn_cast_or_null<UnaryOperator>(parent)) {
            if (u->getOpcode() == UO_LNot) break;
            if (u->getOpcode() == UO_Deref) {
              auto up = state.context->getParents(*u);
              if (up.size() == 1 && up[0].get<UnaryExprOrTypeTraitExpr>() &&
                  !u->getType()->isVariablyModifiedType()) break;
            }
          }
          if (auto *m = dyn_cast_or_null<MemberExpr>(parent)) {
            // A simple field value access is local. Taking its address can
            // pass this exact member to an initializer.
            auto up = state.context->getParents(*m);
            if (up.size() == 1) {
              auto *c = up[0].get<ImplicitCastExpr>();
              auto *a = up[0].get<BinaryOperator>();
              if ((c && c->getCastKind() == CK_LValueToRValue) ||
                  (a && a->isAssignmentOp() && a->getLHS() == m)) break;
            }
          }
          if (auto *call = dyn_cast_or_null<CallExpr>(parent)) {
            if (api(call) == "memset" && child == call->getArg(0)) break;
          }
          return false;
        }
      }
    }
    auto *origin = heapOrigin(expr);
    if (!origin) return false;
    auto name = api(origin);
    if (name == "malloc" || name == "calloc") return true;
    auto *fn = origin->getDirectCallee()->getDefinition();
    if (!fn || !name.empty()) return false;
    bool fresh = false;
    std::vector<const Stmt *> pending{fn->getBody()};
    while (!pending.empty()) {
      auto *s = pending.back();
      pending.pop_back();
      if (auto *ret = dyn_cast<ReturnStmt>(s)) {
        auto *value = ret->getRetValue();
        if (!value) return false;
        if (value->isNullPointerConstant(*state.context, Expr::NPC_ValueDependentIsNotNull)) continue;
        if (!privateAllocation(value, ret, depth + 1)) return false;
        fresh = true;
      } else {
        for (auto *c : s->children()) if (c) pending.push_back(c);
      }
    }
    return fresh;
  }
  Object callIdentity(const CallExpr *call) const {
    auto *callee = call->getDirectCallee();
    Array args;
    for (auto *argument : call->arguments()) args.push_back(state.text(argument->getSourceRange()));
    return Object{{"name", callee->getNameAsString()}, {"usr", state.usr(callee)},
                  {"signature", callee->getType().getCanonicalType().getAsString()},
                  {"arguments", std::move(args)}, {"declaration_file", state.location((callee->getDefinition() ? callee->getDefinition() : callee)->getLocation()).file},
                  {"location", state.location(call->getExprLoc()).json()}};
  }
  Slot cursorSlot(const Expr *expr) const {
    if (auto key = slot(expr); key.first) return key;
    auto *deref = dyn_cast_or_null<UnaryOperator>(plain(expr));
    if (!deref || deref->getOpcode() != UO_Deref) return {};
    auto *cursor = dyn_cast_or_null<VarDecl>(decl(deref->getSubExpr()));
    if (!cursor || !cursor->hasLocalStorage()) return {};
    auto key = slot(addressed(cursor->getInit()));
    if (!key.first) return {};
    // Moving to &(*cursor)->link walks the same container. A different root
    // or passing the cursor by address loses the slot identity.
    for (auto *ref : state.variableReferences[cursor->getCanonicalDecl()]) {
      auto parents = state.context->getParents(*ref);
      if (parents.size() != 1) return {};
      auto *op = parents[0].get<BinaryOperator>();
      if (op && op->isAssignmentOp() && plain(op->getLHS()) == ref) {
        auto *field = dyn_cast_or_null<MemberExpr>(plain(addressed(op->getRHS())));
        auto *base = field ? dyn_cast_or_null<UnaryOperator>(plain(field->getBase())) : nullptr;
        if (!base || base->getOpcode() != UO_Deref || decl(base->getSubExpr()) != cursor) return {};
      }
      if (auto *unary = parents[0].get<UnaryOperator>())
        if (unary->getOpcode() == UO_AddrOf || unary->isIncrementDecrementOp()) return {};
    }
    return key;
  }
  bool releasedArgument(const CallExpr *call, unsigned &i) const {
    if (api(call) == "free") { i = 0; return call->getNumArgs() == 1; }
    auto *fn = call->getDirectCallee();
    auto *body = fn && fn->getDefinition() ? dyn_cast<CompoundStmt>(fn->getDefinition()->getBody()) : nullptr;
    if (!body || body->size() != 1) return false;
    auto *inner = dyn_cast<CallExpr>(*body->body_begin());
    if (!inner || api(inner) != "free" || inner->getNumArgs() != 1) return false;
    auto *param = dyn_cast_or_null<ParmVarDecl>(decl(inner->getArg(0)));
    if (!param || param->getDeclContext() != fn->getDefinition()) return false;
    i = param->getFunctionScopeIndex();
    return i < call->getNumArgs();
  }
  static const Expr *tested(const Expr *expr) {
    expr = plain(expr);
    if (auto *op = dyn_cast_or_null<UnaryOperator>(expr))
      if (op->getOpcode() == UO_LNot) return tested(op->getSubExpr());
    if (auto *cmp = dyn_cast_or_null<BinaryOperator>(expr))
      if (cmp->getOpcode() == BO_EQ || cmp->getOpcode() == BO_NE) {
        auto zero = [](const Expr *e) {
          auto *n = dyn_cast<IntegerLiteral>(plain(e));
          return n && n->getValue().isZero();
        };
        if (zero(cmp->getRHS())) return tested(cmp->getLHS());
        if (zero(cmp->getLHS())) return tested(cmp->getRHS());
      }
    return expr;
  }
  // POSIX initialization succeeds with zero. For a direct status check, record
  // the successor taken on success so a failure-only cleanup has no destroy debt.
  static std::optional<bool> whenInitSucceeds(const Expr *condition, const CallExpr *init) {
    condition = plain(condition);
    if (condition == init) return false;
    if (auto *op = dyn_cast_or_null<UnaryOperator>(condition))
      if (op->getOpcode() == UO_LNot)
        if (auto truth = whenInitSucceeds(op->getSubExpr(), init)) return !*truth;
    if (auto *cmp = dyn_cast_or_null<BinaryOperator>(condition)) {
      auto *left = plain(cmp->getLHS());
      auto *right = plain(cmp->getRHS());
      if (left != init && right != init) return std::nullopt;
      auto *zero = dyn_cast_or_null<IntegerLiteral>(left == init ? right : left);
      if (!zero || !zero->getValue().isZero()) return std::nullopt;
      switch (cmp->getOpcode()) {
        case BO_EQ: case BO_LE: case BO_GE: return true;
        case BO_NE: case BO_LT: case BO_GT: return false;
        default: break;
      }
    }
    return std::nullopt;
  }
  bool descriptorArgument(const CallExpr *call, unsigned index, unsigned depth = 0) const {
    auto name = api(call);
    if (name == "epoll_ctl") return index == 0 || index == 2;
    if (name == "read" || name == "write" || name == "pread" || name == "pwrite" ||
        name == "recv" || name == "send" || name == "ioctl") return index == 0;
    auto *fn = call->getDirectCallee();
    auto *def = fn ? fn->getDefinition() : nullptr;
    if (!name.empty() || !def || index >= def->getNumParams() || depth >= 3) return false;
    auto refs = state.variableReferences.find(def->getParamDecl(index)->getCanonicalDecl());
    if (refs == state.variableReferences.end()) return false;
    for (auto *ref : refs->second) {
      auto node = DynTypedNode::create(*ref);
      for (;;) {
        auto parents = state.context->getParents(node);
        if (parents.size() != 1) break;
        node = parents[0];
        if (auto *inner = node.get<CallExpr>()) {
          for (unsigned n = 0; n < inner->getNumArgs(); ++n)
            if (plain(inner->getArg(n)) == ref && descriptorArgument(inner, n, depth + 1)) return true;
          break;
        }
        if (!node.get<CastExpr>() && !node.get<ParenExpr>()) break;
      }
    }
    return false;
  }
  Slot descriptorSlot(const Expr *expr) const {
    if (auto key = slot(expr); key.first) return key;
    // A direct accessor returning a persistent slot carries the same fd.
    auto *call = dyn_cast_or_null<CallExpr>(plain(expr));
    auto *fn = call && call->getDirectCallee() ? call->getDirectCallee()->getDefinition() : nullptr;
    auto *body = fn ? dyn_cast<CompoundStmt>(fn->getBody()) : nullptr;
    auto *ret = body && body->size() == 1 ? dyn_cast<ReturnStmt>(body->body_back()) : nullptr;
    auto key = ret ? slot(ret->getRetValue()) : Slot{};
    if (auto *param = dyn_cast_or_null<ParmVarDecl>(key.second))
      key.second = decl(call->getArg(param->getFunctionScopeIndex()));
    return key;
  }
  const Expr *unrechecked(const CallExpr *wait) const {
    std::vector<const Expr *> branches, loops;
    auto node = DynTypedNode::create(*wait);
    for (;;) {
      auto parents = state.context->getParents(node);
      if (parents.size() != 1 || parents[0].get<FunctionDecl>()) break;
      const auto *child = node.get<Stmt>();
      node = parents[0];
      if (auto *s = node.get<IfStmt>()) {
        if (child == s->getThen() || child == s->getElse()) branches.push_back(s->getCond());
      } else if (auto *s = node.get<WhileStmt>()) {
        if (child == s->getBody()) loops.push_back(s->getCond());
      } else if (auto *s = node.get<ForStmt>()) {
        if (child == s->getBody() && s->getCond()) loops.push_back(s->getCond());
      } else if (auto *s = node.get<DoStmt>()) {
        if (child == s->getBody()) loops.push_back(s->getCond());
      }
    }
    if (branches.empty()) return nullptr;
    for (auto *branch : branches) {
      llvm::FoldingSetNodeID a;
      tested(branch)->Profile(a, *state.context, true);
      for (auto *loop : loops) {
        llvm::FoldingSetNodeID b;
        tested(loop)->Profile(b, *state.context, true);
        if (a == b) return nullptr;
      }
    }
    return branches.front();
  }
  static const ValueDecl *guardVariable(const Expr *expr) {
    // Explicit integer conversions can map a nonzero size or address to zero.
    expr = expr->IgnoreParenImpCasts();
    while (auto *cast = dyn_cast<ExplicitCastExpr>(expr)) {
      if (cast->getCastKind() != CK_NoOp &&
          !(cast->getCastKind() == CK_BitCast && cast->getType()->isPointerType() &&
            cast->getSubExpr()->getType()->isPointerType())) return nullptr;
      expr = cast->getSubExpr()->IgnoreParenImpCasts();
    }
    auto *ref = dyn_cast<DeclRefExpr>(expr);
    return ref ? cast<ValueDecl>(ref->getDecl()->getCanonicalDecl()) : nullptr;
  }
  bool zeroConstant(const Expr *expr) const {
    return !expr->isValueDependent() &&
           expr->isNullPointerConstant(*state.context, Expr::NPC_ValueDependentIsNotNull);
  }
  const ValueDecl *zeroTestedVariable(const Expr *condition) const {
    auto *expr = condition->IgnoreParenImpCasts();
    if (auto *neg = dyn_cast<UnaryOperator>(expr))
      if (neg->getOpcode() == UO_LNot) return guardVariable(neg->getSubExpr());
    auto *cmp = dyn_cast<BinaryOperator>(expr);
    if (cmp && cmp->getOpcode() == BO_EQ) {
      if (zeroConstant(cmp->getRHS())) return guardVariable(cmp->getLHS());
      if (zeroConstant(cmp->getLHS())) return guardVariable(cmp->getRHS());
    }
    return nullptr;
  }
  bool failureGuard(const Expr *condition, const VarDecl *result,
                    const std::set<const ValueDecl *> &sizes, bool &requiresNull) const {
    if (zeroTestedVariable(condition) == result) return requiresNull = true;
    auto *expr = condition->IgnoreParenImpCasts();
    auto *op = dyn_cast<BinaryOperator>(expr);
    if (!op) return false;
    if (op->getOpcode() == BO_LAnd)
      return failureGuard(op->getLHS(), result, sizes, requiresNull) &&
             failureGuard(op->getRHS(), result, sizes, requiresNull);
    return (op->getOpcode() == BO_GT && sizes.count(guardVariable(op->getLHS())) && zeroConstant(op->getRHS())) ||
           (op->getOpcode() == BO_LT && sizes.count(guardVariable(op->getRHS())) && zeroConstant(op->getLHS()));
  }
  static bool mentions(const Stmt *s, const ValueDecl *v) {
    if (!s) return false;
    if (auto *ref = dyn_cast<DeclRefExpr>(s))
      if (ref->getDecl()->getCanonicalDecl() == v) return true;
    return llvm::any_of(s->children(), [&](auto *child) { return mentions(child, v); });
  }

  static bool localVariable(const Expr *expr) {
    auto *v = dyn_cast_or_null<VarDecl>(decl(expr));
    return v && v->hasLocalStorage() && !v->getType()->isReferenceType();
  }

  bool diagnosticBody(const Stmt *s, bool &output, unsigned depth) const {
    if (!s) return true;
    if (auto *call = dyn_cast<CallExpr>(s)) {
      auto *fn = call->getDirectCallee();
      if (!fn) return false;
      auto name = api(call);
      if (fn->getBuiltinID() && (fn->getNameAsString() == "__builtin_va_start" ||
                                 fn->getNameAsString() == "__builtin_va_end")) {
        auto *args = call->getNumArgs() ? dyn_cast_or_null<VarDecl>(decl(call->getArg(0))) : nullptr;
        return args && args->hasLocalStorage() && !isa<ParmVarDecl>(args) &&
               state.context->hasSameType(args->getType(), state.context->getBuiltinVaListType());
      }
      bool varargs = name == "vfprintf" || name == "vprintf";
      bool emits = varargs || name == "fprintf" || name == "printf" || name == "fputs" ||
                   name == "puts" || name == "perror" || name == "syslog";
      for (unsigned n = 0; n < call->getNumArgs(); ++n) {
        auto *arg = call->getArg(n);
        if (!diagnosticBody(arg, output, depth) || arg->HasSideEffects(*state.context)) return false;
        if (!arg->getType()->isPointerType() || isa<StringLiteral, PredefinedExpr>(plain(arg))) continue;
        auto *v = dyn_cast_or_null<VarDecl>(decl(arg));
        if (varargs && n == call->getNumArgs()-1 && v && v->hasLocalStorage() &&
            state.context->hasSameType(v->getType(), state.context->getBuiltinVaListType())) continue;
        if (v && state.sm->isInSystemHeader(v->getLocation()) &&
            (v->getName() == "stdout" || v->getName() == "stderr")) continue;
        if (!arg->getType()->getPointeeType().isConstQualified()) return false;
      }
      if (emits) { output = true; return true; }
      if (name == "strrchr") return true;
      auto *def = fn->getDefinition();
      return depth < 3 && def && def->getReturnType()->isVoidType() &&
             diagnosticBody(def->getBody(), output, depth + 1);
    }
    if (auto *op = dyn_cast<BinaryOperator>(s)) {
      if (op->isAssignmentOp() && !localVariable(op->getLHS())) return false;
    } else if (auto *op = dyn_cast<UnaryOperator>(s)) {
      if (op->isIncrementDecrementOp() && !localVariable(op->getSubExpr())) return false;
    } else if (auto *ds = dyn_cast<DeclStmt>(s)) {
      for (auto *d : ds->decls()) {
        auto *v = dyn_cast<VarDecl>(d);
        if (!v || !v->hasLocalStorage() || v->hasAttr<CleanupAttr>()) return false;
      }
    } else if (auto *expr = dyn_cast<Expr>(s)) {
      if (expr->getType().isVolatileQualified() || expr->getType()->isAtomicType() ||
          !isa<CastExpr, DeclRefExpr, ParenExpr, StringLiteral, IntegerLiteral, CharacterLiteral,
               FloatingLiteral, ConstantExpr, PredefinedExpr, MemberExpr, ConditionalOperator, UnaryExprOrTypeTraitExpr>(s))
        return false;
    } else if (!isa<CompoundStmt, IfStmt, SwitchStmt, CaseStmt, DefaultStmt, ReturnStmt, BreakStmt, NullStmt>(s)) {
      return false;
    }
    for (auto *child : s->children()) if (!diagnosticBody(child, output, depth)) return false;
    return true;
  }

  bool diagnostic(const Stmt *stmt, const VarDecl *result, Array &externalLogs) const {
    auto *call = dyn_cast_or_null<CallExpr>(stmt);
    auto *fn = call ? call->getDirectCallee() : nullptr;
    if (auto *loop = dyn_cast<DoStmt>(stmt)) {
      auto *zero = dyn_cast<IntegerLiteral>(plain(loop->getCond()));
      return zero && zero->getValue().isZero() && diagnostic(loop->getBody(), result, externalLogs);
    }
    if (auto *block = dyn_cast<CompoundStmt>(stmt))
      return !block->body_empty() && llvm::all_of(block->body(), [&](auto *part) {
        return diagnostic(part, result, externalLogs);
      });
    if (!fn || mentions(call, result)) return false;
    for (auto *arg : call->arguments())
      if (arg->HasSideEffects(*state.context) || addressed(arg)) return false;
    if (!api(call).empty()) {
      bool output = false;
      return diagnosticBody(call, output, 0) && output;
    }
    if (!fn->getReturnType()->isVoidType()) return false;
    for (auto *p : fn->parameters())
      if (p->getType()->isPointerType() && !p->getType()->getPointeeType().isConstQualified()) return false;
    for (auto *arg : call->arguments())
      if (arg->getType()->isPointerType() && !arg->getType()->getPointeeType().isConstQualified() &&
          !isa<StringLiteral, PredefinedExpr>(plain(arg))) return false;
    if (auto *def = fn->getDefinition()) {
      bool output = false;
      return diagnosticBody(def->getBody(), output, 0) && output;
    }
    externalLogs.push_back(callIdentity(call));
    return true;
  }
  bool pureAllocator(const FunctionDecl *fn, Array &externalLogs) const {
    auto *body = dyn_cast<CompoundStmt>(fn->getBody());
    if (!body || !fn->getReturnType()->isPointerType()) return false;
    auto refs = state.functionReferences.find(fn->getCanonicalDecl());
    if (refs != state.functionReferences.end())
      for (auto *use : refs->second) if (!state.directInvocations.lookup(use)) return false;
    const VarDecl *result = nullptr;
    const CallExpr *allocator = nullptr;
    std::set<const ValueDecl *> sizeParameters, zeroGuards;
    auto forwardedPointer = [](const Expr *expr) -> const Expr * {
      while (expr) {
        expr = expr->IgnoreParens();
        auto *cast = dyn_cast<CastExpr>(expr);
        if (!cast) break;
        if (!cast->getType()->isPointerType() || !cast->getSubExpr()->getType()->isPointerType())
          return nullptr;
        expr = cast->getSubExpr();
      }
      return expr;
    };
    auto ordinary = [&](const Expr *expr) {
      auto *call = dyn_cast_or_null<CallExpr>(forwardedPointer(expr));
      if (!call || allocator || !allocation(api(call))) return false;
      for (auto *arg : call->arguments()) {
        auto *ref = dyn_cast<DeclRefExpr>(arg->IgnoreParenImpCasts());
        if (!ref || !isa<ParmVarDecl>(ref->getDecl()) ||
            !state.context->hasSameUnqualifiedType(arg->getType(), ref->getType())) return false;
        if (ref->getType()->isIntegerType()) sizeParameters.insert(decl(ref));
      }
      allocator = call;
      return true;
    };
    for (auto *stmt : body->body()) {
      if (auto *ds = dyn_cast<DeclStmt>(stmt)) {
        auto *var = ds->isSingleDecl() ? dyn_cast<VarDecl>(ds->getSingleDecl()) : nullptr;
        if (!var || !var->hasLocalStorage() || !var->getType()->isPointerType() ||
            !ordinary(var->getInit())) return false;
        result = var;
      } else if (auto *guard = dyn_cast<IfStmt>(stmt)) {
        if (guard->getInit() || guard->getConditionVariable() || guard->getElse()) return false;
        if (result) {
          bool requiresNull = false;
          if (!failureGuard(guard->getCond(), result, sizeParameters, requiresNull) || !requiresNull) return false;
        } else {
          auto *value = zeroTestedVariable(guard->getCond());
          if (!isa_and_nonnull<ParmVarDecl>(value)) return false;
          zeroGuards.insert(value);
        }
        auto *arm = guard->getThen();
        if (auto *compound = dyn_cast<CompoundStmt>(arm)) {
          if (compound->body_empty()) return false;
          for (auto *s : compound->body())
            if (s != compound->body_back() && (!result || !diagnostic(s, result, externalLogs))) return false;
          arm = compound->body_back();
        }
        auto *ret = dyn_cast_or_null<ReturnStmt>(arm);
        if (!ret || !ret->getRetValue() || !ret->getRetValue()->isNullPointerConstant(
            *state.context, Expr::NPC_ValueDependentIsNotNull)) return false;
      } else if (auto *ret = dyn_cast<ReturnStmt>(stmt)) {
        if (stmt != body->body_back() || !ret->getRetValue()) return false;
        if (!result && !ordinary(ret->getRetValue())) return false;
        if (result && decl(forwardedPointer(ret->getRetValue())) != result) return false;
      } else return false;
    }
    return allocator && isa<ReturnStmt>(body->body_back()) &&
      std::all_of(zeroGuards.begin(), zeroGuards.end(), [&](auto *v) { return sizeParameters.count(v); });
  }
  Object identity(Slot s) const {
    return Object{{"slot", state.usr(s.first)}, {"receiver", state.usr(s.second)}};
  }
  static bool emptyOperation(const Stmt *s) {
    if (!s) return false;
    if (auto *paren = dyn_cast<ParenExpr>(s)) return emptyOperation(paren->getSubExpr());
    if (isa<NullStmt>(s) || isa<IntegerLiteral>(s)) return true;
    if (auto *block = dyn_cast<CompoundStmt>(s))
      return std::all_of(block->body_begin(), block->body_end(), emptyOperation);
    if (auto *loop = dyn_cast<DoStmt>(s)) {
      auto *v = dyn_cast<IntegerLiteral>(plain(loop->getCond()));
      return v && v->getValue().isZero() && emptyOperation(loop->getBody());
    }
    if (auto *cast = dyn_cast<CastExpr>(s))
      return cast->getType()->isVoidType() && (decl(cast->getSubExpr()) || emptyOperation(cast->getSubExpr()));
    return false;
  }
  struct Window {
    std::set<std::string> workers;
    Array steps;
    bool known = true, joined = false;
    const Stmt *noOp = nullptr;
    bool bracketed = false;
  };
  bool lockPointer(QualType type) const {
    if (!type->isPointerType()) return false;
    auto pointee = type->getPointeeType();
    for (;;) {
      if (auto *alias = dyn_cast<TypedefType>(pointee.getTypePtr())) {
        auto name = alias->getDecl()->getName();
        if (name == "pthread_mutex_t" || name == "pthread_rwlock_t") return true;
      }
      auto next = pointee.getSingleStepDesugaredType(*state.context);
      if (next == pointee) return false;
      pointee = next;
    }
  }
  std::string lockSlot(const Expr *arg) const {
    auto key = slot(addressed(arg));
    auto *base = dyn_cast_or_null<VarDecl>(key.second ? key.second : key.first);
    if (!base || !base->isFileVarDecl() || (key.second && base->getType()->isPointerType())) return "";
    return state.usr(base) + (key.second ? "." + state.usr(key.first) : "");
  }
  bool projectLockCall(const CallExpr *call) const {
    auto *fn = call->getDirectCallee();
    if (!fn || !api(call).empty()) return false;
    if (!fn->hasBody()) return !fn->hasAttr<PureAttr>() && !fn->hasAttr<ConstAttr>();
    return llvm::any_of(call->arguments(), [&](const Expr *a) { return lockPointer(a->getType()); });
  }
  static StringRef systemLock(StringRef name) {
    if (name == "pthread_mutex_lock" || name == "pthread_rwlock_wrlock") return "exclusive";
    if (name == "pthread_rwlock_rdlock") return "shared";
    if (name == "pthread_mutex_unlock" || name == "pthread_rwlock_unlock") return "unlock";
    return "";
  }
  // A nested branch or complete loop iteration preserves the incoming locks
  // only when its acquisitions and releases cancel on each supported path.
  bool neutral(const Stmt *s, std::vector<Slot> &pending, unsigned depth = 0) const {
    if (!s) return true;
    if (isa<GotoStmt, IndirectGotoStmt, LabelStmt>(s)) return false;
    if (isa<ReturnStmt, BreakStmt, ContinueStmt>(s) && !pending.empty()) return false;
    if (auto *call = dyn_cast<CallExpr>(s)) {
      auto name = api(call);
      if (name == "pthread_mutex_lock" || name == "pthread_mutex_unlock") {
        auto key = slot(addressed(call->getArg(0)));
        if (!key.first) return false;
        if (name == "pthread_mutex_lock") pending.push_back(key);
        else {
          auto found = std::find(pending.begin(), pending.end(), key);
          if (found == pending.end()) return false;
          pending.erase(found);
        }
        return true;
      }
      if (name == "pthread_create" || name == "pthread_join" || name == "signal" ||
          name.rfind("pthread_rwlock_", 0) == 0 || name == "pthread_mutex_trylock") return false;
      auto *callee = call->getDirectCallee();
      if (!callee || projectLockCall(call)) return false;
      if (name.empty() && callee->hasBody()) {
        std::vector<Slot> nested;
        if (depth >= 4 || !neutral(callee->getBody(), nested, depth+1) || !nested.empty()) return false;
      }
    }
    if (auto *branch = dyn_cast<IfStmt>(s)) {
      if (!neutral(branch->getCond(), pending, depth)) return false;
      auto yes = pending, no = pending;
      if (!neutral(branch->getThen(), yes, depth) ||
          !neutral(branch->getElse(), no, depth) || yes != no) return false;
      pending = std::move(yes);
      return true;
    }
    auto initial = pending;
    for (auto *child : s->children()) if (!neutral(child, pending, depth)) return false;
    return !isa<DoStmt, WhileStmt, ForStmt>(s) || initial == pending;
  }
  bool changesWindow(const Stmt *s) const {
    std::vector<Slot> pending;
    return !neutral(s, pending) || !pending.empty();
  }
  // Replay contract-dependent effects in source order. A completed branch or
  // loop can be skipped only when each alternative restores its entry state.
  bool lockSteps(const Stmt *s, Array &steps) const {
    if (!s) return true;
    if (auto *call = dyn_cast<CallExpr>(s)) {
      if (noOperation(call)) return true;
      auto action = systemLock(api(call));
      if (!action.empty()) {
        auto key = lockSlot(call->getArg(0));
        if (key.empty()) return false;
        steps.push_back(Object{{"action", action.str()}, {"slot", key}});
        return true;
      }
      if (projectLockCall(call)) {
        Object slots;
        auto *callee = call->getDirectCallee();
        for (unsigned n = 0; n < call->getNumArgs(); ++n) {
          auto *arg = call->getArg(n);
          if (arg->HasSideEffects(*state.context)) return false;
          if (!lockPointer(arg->getType()) &&
              !(n < callee->getNumParams() && lockPointer(callee->getParamDecl(n)->getType()))) continue;
          auto key = lockSlot(arg);
          if (!key.empty()) slots[std::to_string(n)] = key;
        }
        steps.push_back(Object{{"call", callIdentity(call)}, {"slots", std::move(slots)}});
        return true;
      }
    }
    if (!changesWindow(s)) return true;
    if (auto *block = dyn_cast<CompoundStmt>(s)) {
      for (auto *child : block->body()) if (!lockSteps(child, steps)) return false;
      return true;
    }
    auto balanced = [&](const Stmt *arm) {
      Array effects;
      if (!lockSteps(arm, effects)) return false;
      if (!effects.empty()) steps.push_back(Object{{"balanced", std::move(effects)}});
      return true;
    };
    if (auto *branch = dyn_cast<IfStmt>(s))
      return !changesWindow(branch->getCond()) && balanced(branch->getThen()) && balanced(branch->getElse());
    if (auto *loop = dyn_cast<WhileStmt>(s)) return !changesWindow(loop->getCond()) && balanced(loop->getBody());
    if (auto *loop = dyn_cast<DoStmt>(s)) return !changesWindow(loop->getCond()) && balanced(loop->getBody());
    if (auto *loop = dyn_cast<ForStmt>(s))
      return !changesWindow(loop->getInit()) && !changesWindow(loop->getCond()) &&
             !changesWindow(loop->getInc()) && balanced(loop->getBody());
    return false;
  }
  bool noOperation(const Stmt *s) const {
    auto *call = dyn_cast<CallExpr>(s);
    auto *target = call ? call->getDirectCallee() : nullptr;
    return (isa<NullStmt>(s) && state.emptyStatementMacros.count(s->getBeginLoc().getRawEncoding())) ||
           (s->getBeginLoc().isMacroID() && emptyOperation(s)) ||
           (target && target->isInlined() && emptyOperation(target->getBody()));
  }
  bool guardBoundary(const Stmt *s, bool opening) const {
    if (!noOperation(s)) return false;
    const auto *call = dyn_cast<CallExpr>(s);
    std::string name;
    if (s->getBeginLoc().isMacroID())
      name = Lexer::getImmediateMacroName(s->getBeginLoc(), *state.sm, state.context->getLangOpts()).lower();
    else if (auto empty = state.emptyStatementMacros.find(s->getBeginLoc().getRawEncoding());
             empty != state.emptyStatementMacros.end())
      name = StringRef(empty->second).lower();
    else if (call && call->getDirectCallee())
      name = StringRef(call->getDirectCallee()->getNameAsString()).lower();
    bool releases = name.find("unlock") != std::string::npos || name.find("release") != std::string::npos ||
                    name.find("leave") != std::string::npos || name.find("exit") != std::string::npos;
    bool acquires = name.find("lock") != std::string::npos || name.find("acquire") != std::string::npos ||
                    name.find("enter") != std::string::npos;
    if (releases || acquires) return opening ? acquires && !releases : releases;
    if (call && call->getDirectCallee())
      for (auto *param : call->getDirectCallee()->parameters())
        if (param->getType().getAsString().find("pthread_mutex_t") != std::string::npos) return true;
    return false;
  }
  bool usedInCondition(const Expr *ref) const {
    auto node = DynTypedNode::create(*ref);
    for (;;) {
      auto parents = state.context->getParents(node);
      if (parents.size() != 1) return false;
      auto *child = node.get<Stmt>();
      node = parents[0];
      if (auto *s = node.get<IfStmt>()) return child == s->getCond();
      if (auto *s = node.get<WhileStmt>()) return child == s->getCond();
      if (auto *s = node.get<DoStmt>()) return child == s->getCond();
      if (auto *s = node.get<ForStmt>()) return child == s->getCond();
      if (!node.get<Expr>()) return false;
    }
  }
  Window window(const Stmt *site) const {
    Window result;
    std::vector<const Stmt *> prefix;
    auto node = DynTypedNode::create(*site);
    for (;;) {
      auto parents = state.context->getParents(node);
      if (parents.size() != 1) { result.known = false; return result; }
      if (parents[0].get<FunctionDecl>()) break;
      if (auto *block = parents[0].get<CompoundStmt>()) {
        auto end = std::find(block->body_begin(), block->body_end(), node.get<Stmt>());
        prefix.insert(prefix.begin(), block->body_begin(), end);
        if (!result.noOp && end != block->body_end()) {
          auto boundary = [&](const Stmt *s) { return guardBoundary(s, true) || guardBoundary(s, false); };
          auto previous = std::find_if(std::make_reverse_iterator(end), std::make_reverse_iterator(block->body_begin()),
                                       boundary);
          if (previous != std::make_reverse_iterator(block->body_begin()) && guardBoundary(*previous, true)) {
            result.noOp = *previous;
            auto next = std::find_if(std::next(end), block->body_end(), boundary);
            result.bracketed = next != block->body_end() && guardBoundary(*next, false);
          }
        }
      }
      if (auto *parent = parents[0].get<Stmt>()) {
        if (isa<DoStmt, WhileStmt, ForStmt, LabelStmt>(parent))
          prefix.insert(prefix.begin(), parent);
        if (auto *branch = dyn_cast<IfStmt>(parent))
          if (node.get<Stmt>() != branch->getCond() && changesWindow(branch->getCond())) {
            result.known = false; return result;
          }
      }
      node = parents[0];
    }
    for (auto *stmt : prefix) {
      auto *call = dyn_cast<CallExpr>(stmt);
      auto name = api(call);
      if (noOperation(stmt)) continue;
      if (name == "pthread_create" && call->getNumArgs() == 4) {
        const Expr *arg = call->getArg(2);
        if (auto *target = addressed(arg)) arg = target;
        if (auto *worker = dyn_cast_or_null<FunctionDecl>(decl(arg))) result.workers.insert(state.usr(worker));
      } else if (name == "signal" && call->getNumArgs() == 2) {
        auto *arg = call->getArg(1);
        const auto *handler = addressed(arg) ? addressed(arg) : arg;
        if (auto *fn = dyn_cast_or_null<FunctionDecl>(decl(handler))) result.workers.insert(state.usr(fn));
        else result.workers.clear();
      } else if (name == "pthread_join") {
        result.workers.clear();
        result.joined = true;
      } else if (!lockSteps(stmt, result.steps)) { result.known = false; break; }
    }
    return result;
  }

public:
  explicit CandidateStructure(State &s) : state(s) {
    std::map<const FunctionDecl *, std::set<const FunctionDecl *>> children;
    for (auto &item : state.directInvocations) {
      auto *target = item.second->getDirectCallee();
      if (!target) continue;
      auto node = DynTypedNode::create(*item.second);
      for (;;) {
        auto parents = state.context->getParents(node);
        if (parents.size() != 1) break;
        node = parents[0];
        if (auto *caller = node.get<FunctionDecl>()) {
          children[caller->getCanonicalDecl()].insert(target->getCanonicalDecl());
          callers[target->getCanonicalDecl()].emplace_back(caller->getCanonicalDecl(), item.second);
          break;
        }
      }
    }
    for (auto &row : callers)
      std::sort(row.second.begin(), row.second.end(), [&](const Caller &a, const Caller &b) {
        return state.sm->isBeforeInTranslationUnit(a.second->getBeginLoc(), b.second->getBeginLoc());
      });
    auto addRoot = [&](const FunctionDecl *fn) {
      fn = fn->getCanonicalDecl();
      auto id = state.usr(fn);
      std::vector<const FunctionDecl *> todo{fn};
      while (!todo.empty()) {
        auto *next = todo.back(); todo.pop_back();
        if (!entryRoots[next].insert(id).second) continue;
        auto edge = children.find(next);
        if (edge != children.end()) todo.insert(todo.end(), edge->second.begin(), edge->second.end());
      }
    };
    for (const auto &range : state.functions) {
      auto *fn = range.decl;
      if (!fn || fn->isMain() || isa<CXXConstructorDecl, CXXDestructorDecl>(fn) ||
          fn->hasAttr<ConstructorAttr>() || fn->hasAttr<DestructorAttr>()) continue;
      auto registered = state.registrations.find(fn->getCanonicalDecl());
      bool callback = registered != state.registrations.end() && !registered->second.empty();
      if (fn->hasExternalFormalLinkage() && !callback) externalRoots.insert(state.usr(fn));
      if (callback || fn->hasExternalFormalLinkage()) addRoot(fn);
    }
    std::set<const ValueDecl *> closedLocals;
    for (auto &item : state.directInvocations) {
      auto *call = item.second;
      if (!call->getNumArgs()) continue;
      auto name = api(call);
      if (name == "close")
        if (auto *local = dyn_cast_or_null<VarDecl>(decl(call->getArg(0))))
          if (local->hasLocalStorage()) closedLocals.insert(local);
      for (unsigned n = 0; n < call->getNumArgs(); ++n) {
        auto *arg = call->getArg(n);
        if (!arg->getType()->isIntegerType()) continue;
        auto key = descriptorSlot(arg);
        if (!key.first || name == "close") continue;
        bool native = descriptorArgument(call, n);
        if (native || (name.empty() && call->getDirectCallee()))
          ioUses[key.first].push_back({call, n, native, key});
      }
      if (!destroyFor(name).empty()) {
        auto key = slot(addressed(call->getArg(0)));
        if (auto *field = dyn_cast_or_null<FieldDecl>(key.first))
          initializers[cast<RecordDecl>(field->getParent()->getCanonicalDecl())].push_back(call);
      }
    }
    auto byLocation = [&](const CallExpr *a, const CallExpr *b) {
      return state.sm->isBeforeInTranslationUnit(a->getBeginLoc(), b->getBeginLoc());
    };
    for (auto &group : initializers) std::sort(group.second.begin(), group.second.end(), byLocation);
    for (auto &group : ioUses)
      std::stable_sort(group.second.begin(), group.second.end(),
        [&](const DescriptorUse &a, const DescriptorUse &b) { return byLocation(a.call, b.call); });
    auto recordStore = [&](const Expr *expr) {
      auto p = state.context->getParents(*expr);
      auto *op = p.size() == 1 ? p[0].get<BinaryOperator>() : nullptr;
      if (!op || op->getOpcode() != BO_Assign || op->getLHS() != expr) return;
      auto key = slot(expr);
      if (key.first) if (auto *origin = heapOrigin(op->getRHS())) heapStores[key].push_back(origin);
    };
    for (auto &item : state.variableReferences)
      if (item.first->isFileVarDecl())
        for (auto *expr : item.second) recordStore(expr);
    for (auto *expr : state.protocolMemberStores) recordStore(expr);
    // The CFG consumer verifies which binding reaches the close.
    for (const auto &item : state.variableReferences) {
      auto *var = item.first;
      if (!closedLocals.count(var)) continue;
      if (auto key = slot(var->getInit()); key.first) fdAliases[var].insert(key);
      for (auto *ref : item.second) {
        auto node = DynTypedNode::create(*ref);
        for (;;) {
          auto parents = state.context->getParents(node);
          if (parents.size() != 1) break;
          node = parents[0];
          if (auto *op = node.get<BinaryOperator>()) {
            if (op->getOpcode() == BO_Assign) {
              auto key = slot(plain(op->getRHS()) == ref ? op->getLHS() : op->getRHS());
              if (key.first) fdAliases[var].insert(key);
            }
            break;
          }
          if (!node.get<CastExpr>() && !node.get<ParenExpr>()) break;
        }
      }
    }
    for (const auto &binding : fdAliases)
      aliasedDescriptors.insert(binding.second.begin(), binding.second.end());
  }

  Array entryPrefixes(const FunctionDecl *fn, std::set<const FunctionDecl *> &active) const {
    fn = fn->getCanonicalDecl();
    auto registrations = state.registrations.find(fn);
    if (fn->hasExternalFormalLinkage() ||
        (registrations != state.registrations.end() && !registrations->second.empty())) {
      Array root;
      root.push_back(Array{});
      return root;
    }
    if (auto cached = callerPrefixes.find(fn); cached != callerPrefixes.end()) return cached->second;
    if (active.size() >= 12 || !active.insert(fn).second) return {};
    Array paths;
    auto found = callers.find(fn);
    if (found != callers.end()) for (auto [caller, call] : found->second) {
      auto local = window(call);
      if (!local.known) continue;
      for (const auto &prefix : entryPrefixes(caller, active)) {
        auto path = *prefix.getAsArray();
        for (const auto &step : local.steps) path.push_back(step);
        if (!llvm::any_of(paths, [&](const auto &row) { return *row.getAsArray() == path; }))
          paths.push_back(std::move(path));
        if (paths.size() >= 32) break;
      }
      if (paths.size() >= 32) break;
    }
    active.erase(fn);
    if (paths.size() >= 32) paths.clear();
    if (active.empty()) callerPrefixes.emplace(fn, paths);
    return paths;
  }

  Object access(const Expr *ref, const FunctionDecl *fn) const {
    auto current = window(ref);
    if (!current.known) return Object{{"known", false}};
    Array workers;
    std::set<const FunctionDecl *> active;
    auto paths = entryPrefixes(fn, active);
    auto registrations = state.registrations.find(fn->getCanonicalDecl());
    if (registrations != state.registrations.end())
      for (auto *call : registrations->second) {
        auto earlier = window(call);
        if (earlier.known) current.workers.insert(earlier.workers.begin(), earlier.workers.end());
      }
    for (const auto &worker : current.workers) workers.push_back(worker);
    Array roots;
    auto found = entryRoots.find(fn->getCanonicalDecl());
    bool reachable = false;
    if (!current.joined && found != entryRoots.end())
      for (const auto &root : found->second) {
        roots.push_back(root);
        reachable |= externalRoots.count(root) != 0;
      }
    return Object{{"prefixes", std::move(paths)}, {"steps", std::move(current.steps)}, {"workers", std::move(workers)}, {"entry_roots", std::move(roots)},
      {"independent_entry", reachable}, {"control_use", usedInCondition(ref)}, {"bracketed", current.bracketed}, {"joined", current.joined},
      {"no_op", current.noOp ? state.location(current.noOp->getBeginLoc()).json() : Object{}}};
  }

  bool lockDiagnostic(const Stmt *stmt) const {
    if (auto *block = dyn_cast<CompoundStmt>(stmt))
      return llvm::all_of(block->body(), [&](auto *child) { return lockDiagnostic(child); });
    bool output = false;
    return isa<CallExpr>(stmt) && diagnosticBody(stmt, output, 0) && output;
  }

  // Candidate windows model the ordinary blocking call on an addressed slot.
  // This summary cannot prove that pthread returned success.
  Object lockForwarder(const FunctionDecl *fn) const {
    auto *body = dyn_cast_or_null<CompoundStmt>(fn->getBody());
    if (!fn->getReturnType()->isVoidType() || !body || body->body_empty() || body->size() > 3)
      return {};
    auto it = body->body_begin(), end = body->body_end();
    auto *guard = dyn_cast<IfStmt>(*it);
    if (guard && ++it == end) return {};
    const VarDecl *status = nullptr;
    const Expr *expr = dyn_cast<Expr>(*it);
    if (auto *ds = dyn_cast<DeclStmt>(*it)) {
      status = ds->isSingleDecl() ? dyn_cast<VarDecl>(ds->getSingleDecl()) : nullptr;
      if (!status || !status->hasLocalStorage() || status->hasAttrs() || status->getType().isVolatileQualified() ||
          !state.context->hasSameUnqualifiedType(status->getType(), state.context->IntTy)) return {};
      expr = status->getInit();
    }
    auto *call = expr ? dyn_cast<CallExpr>(expr->IgnoreParenImpCasts()) : nullptr;
    if (!call || call->getNumArgs() != 1) return {};
    auto action = systemLock(api(call));
    if (action.empty()) return {};
    auto *ref = dyn_cast<DeclRefExpr>(call->getArg(0)->IgnoreParenImpCasts());
    auto *formal = ref ? dyn_cast<ParmVarDecl>(ref->getDecl()) : nullptr;
    if (!formal || !lockPointer(formal->getType())) return {};
    auto refersTo = [](const Expr *expr, const VarDecl *var) {
      auto *ref = dyn_cast<DeclRefExpr>(expr->IgnoreParenImpCasts());
      return ref && ref->getDecl() == var;
    };
    if (guard) {
      auto *neg = dyn_cast<UnaryOperator>(guard->getCond()->IgnoreParenImpCasts());
      if (guard->getElse() || guard->getInit() || guard->getConditionVariable() || !neg ||
          neg->getOpcode() != UO_LNot || !refersTo(neg->getSubExpr(), formal)) return {};
      const Stmt *last = guard->getThen();
      if (auto *block = dyn_cast<CompoundStmt>(last)) {
        if (block->body_empty()) return {};
        last = block->body_back();
        for (auto *stmt : block->body()) if (stmt != last && !lockDiagnostic(stmt)) return {};
      }
      auto *ret = dyn_cast<ReturnStmt>(last);
      if (!ret || ret->getRetValue()) return {};
    }
    if (++it != end) {
      auto *check = dyn_cast<IfStmt>(*it);
      if (++it != end || !status || !check || check->getElse() || check->getInit() ||
          check->getConditionVariable()) return {};
      auto *test = dyn_cast<BinaryOperator>(check->getCond()->IgnoreParenImpCasts());
      if (!test || test->getOpcode() != BO_NE || !refersTo(test->getLHS(), status) ||
          !zeroConstant(test->getRHS()) || !lockDiagnostic(check->getThen())) return {};
    }
    return Object{{"action", action.str()}, {"argument", formal->getFunctionScopeIndex()}};
  }

  Object collect(const FunctionDecl *fn, const CFG *cfg) const {
    Array rows;
    if (!cfg) return Object{};
    for (auto *block : *cfg) {
      unsigned ordinal = 0;
      for (const auto &entry : *block) {
        ++ordinal;
        auto elem = entry.getAs<CFGStmt>();
        if (!elem) continue;
        auto *stmt = elem->getStmt();
        auto add = [&](StringRef kind, Object detail) {
          detail["kind"] = kind.str();
          detail["location"] = state.location(stmt->getBeginLoc()).json();
          detail["block"] = block->getBlockID();
          detail["ordinal"] = ordinal;
          rows.push_back(std::move(detail));
        };
        if (auto *call = dyn_cast<CallExpr>(stmt)) {
          auto name = api(call);
          if (name == "pthread_cond_wait" || name == "pthread_cond_timedwait" || name == "pthread_cond_clockwait")
            if (auto *predicate = unrechecked(call))
              add("wait_if", Object{{"predicate", state.text(predicate->getSourceRange())},
                                    {"guard", state.location(predicate->getExprLoc()).json()}, {"api", name}});
          if (!call->getNumArgs()) continue;
          if (name == "close") {
            auto direct = slot(call->getArg(0));
            auto *alias = direct.first ? nullptr : decl(call->getArg(0));
            std::set<Slot> keys;
            if (direct.first) keys.insert(direct);
            else if (fdAliases.count(alias)) keys = fdAliases.at(alias);
            for (auto key : keys) {
              auto closed = identity(key);
              closed["alias"] = state.usr(alias);
              closed["closed_expression"] = state.text(call->getArg(0)->getSourceRange());
              add("fd_close_slot", std::move(closed));
              auto found = ioUses.find(key.first);
              if (found == ioUses.end()) continue;
              for (const auto &use : found->second) {
                auto site = state.location(use.call->getExprLoc());
                bool local = state.owner(site).getString("usr") == state.usr(fn);
                if (key != use.slot && (local || !isa_and_nonnull<ParmVarDecl>(key.second) ||
                                        !isa_and_nonnull<ParmVarDecl>(use.slot.second))) continue;
                auto row = identity(key);
                row["use"] = site.json(); row["io_api"] = use.call->getDirectCallee()->getNameAsString();
                row["local_use"] = local; row["alias"] = state.usr(alias);
                row["closed_expression"] = state.text(call->getArg(0)->getSourceRange());
                if (!use.native) {
                  row["io_call"] = callIdentity(use.call);
                  row["fd_argument"] = use.index;
                }
                add("close", std::move(row));
              }
            }
          } else {
            for (unsigned n = 0; n < call->getNumArgs(); ++n) {
              auto key = descriptorSlot(call->getArg(n));
              if (key.first && ioUses.count(key.first)) add("io_use", identity(key));
            }
          }
          unsigned index;
          if (releasedArgument(call, index)) {
            auto *arg = plain(call->getArg(index));
            auto *owner = decl(arg);
            if (!owner) continue;
            add("release", Object{{"object", state.usr(owner)}});
            auto *record = arg->getType()->isPointerType() ? arg->getType()->getPointeeType()->getAsRecordDecl() : nullptr;
            if (!record) continue;
            auto found = initializers.find(cast<RecordDecl>(record->getCanonicalDecl()));
            if (found == initializers.end()) continue;
            bool fresh = privateAllocation(call->getArg(index), call);
            for (auto *init : found->second) {
              auto member = slot(addressed(init->getArg(0)));
              auto site = state.location(init->getExprLoc());
              auto initOwner = state.owner(site);
              bool local = initOwner.getString("usr") == state.usr(fn);
              if (local ? member.second != owner : fresh) continue;
              add("release_sync_parent", Object{{"object", state.usr(owner)}, {"slot", state.usr(member.first)},
                {"init", site.json()}, {"local_init", local}, {"destroy", destroyFor(api(init)).str()}});
            }
          }
          auto member = slot(addressed(call->getArg(0)));
          if (member.first && member.second) {
            Object row{{"object", state.usr(member.second)}, {"slot", state.usr(member.first)}, {"api", name}};
            if (!destroyFor(name).empty() && block->succ_size() == 2) {
              auto *condition = dyn_cast_or_null<Expr>(block->getTerminatorCondition());
              if (auto truth = whenInitSucceeds(condition, call)) {
                auto edge = block->succ_begin();
                if (!*truth) ++edge;
                auto *success = edge->getReachableBlock();
                row["success_block"] = success ? static_cast<int>(success->getBlockID()) : -1;
              }
            }
            add("member_call", std::move(row));
          }
          for (auto *arg : call->arguments()) {
            if (auto *v = decl(arg)) if (arg->getType()->isPointerType())
              add("pass", Object{{"object", state.usr(v)}});
          }
        } else if (auto *op = dyn_cast<BinaryOperator>(stmt)) {
          if (!op->isAssignmentOp()) continue;
          auto key = cursorSlot(op->getLHS());
          auto *right = plain(op->getRHS());
          if (op->getLHS()->getType()->isIntegerType()) {
            auto *left = decl(op->getLHS());
            auto *value = decl(right);
            auto source = slot(right);
            if (fdAliases.count(left) || fdAliases.count(value) || aliasedDescriptors.count(key)) {
              auto row = identity(key.first ? key : source);
              row["alias"] = op->getOpcode() == BO_Assign ? state.usr(key.first ? value : left) : "";
              row["written"] = state.usr(key.first ? key.first : left);
              add("fd_assignment", std::move(row));
            }
          }
          if (op->getOpcode() != BO_Assign) continue;
          if (key.first && right->getType()->isIntegerType() && !right->isValueDependent())
            if (auto n = right->getIntegerConstantExpr(*state.context))
              if (n->isAllOnes()) add("invalidate", identity(key));
          auto *link = dyn_cast<MemberExpr>(right);
          auto *node = link ? dyn_cast_or_null<VarDecl>(decl(link->getBase())) : nullptr;
          if (key.first && key.first->getType()->isPointerType() && node) {
            for (const auto &store : heapStores) {
              if (key != store.first && !(key.first == store.first.first &&
                  isa_and_nonnull<ParmVarDecl>(key.second) && isa_and_nonnull<ParmVarDecl>(store.first.second))) continue;
              for (auto *origin : store.second) {
                auto row = identity(key);
                row["object"] = state.usr(node);
                row["allocation"] = state.location(origin->getExprLoc()).json();
                row["node_name"] = node->getNameAsString();
                row["slot_expression"] = state.text(op->getLHS()->getSourceRange());
                if (!allocation(api(origin))) row["allocation_call"] = callIdentity(origin);
                add("detach", std::move(row));
              }
            }
          }
          if (auto *var = dyn_cast_or_null<VarDecl>(decl(op->getLHS())))
            if (var->hasLocalStorage() && var->getType()->isPointerType()) {
              auto row = identity(cursorSlot(right));
              row["object"] = state.usr(var);
              add("bind_pointer", std::move(row));
            }
          if (auto *v = decl(right)) if (right->getType()->isPointerType())
            add("pass", Object{{"object", state.usr(v)}});
        } else if (auto *mutation = dyn_cast<UnaryOperator>(stmt)) {
          if (mutation->isIncrementDecrementOp()) {
            auto key = slot(mutation->getSubExpr());
            auto *v = decl(mutation->getSubExpr());
            if (fdAliases.count(v) || aliasedDescriptors.count(key)) {
              auto row = identity(key);
              row["written"] = state.usr(key.first ? key.first : v);
              row["alias"] = "";
              add("fd_assignment", std::move(row));
            }
          }
        } else if (auto *ret = dyn_cast<ReturnStmt>(stmt)) {
          if (auto *v = decl(ret->getRetValue())) add("pass", Object{{"object", state.usr(v)}});
        } else if (auto *ds = dyn_cast<DeclStmt>(stmt)) {
          for (auto *d : ds->decls()) if (auto *v = dyn_cast<VarDecl>(d)) {
            if (fdAliases.count(v->getCanonicalDecl()) && v->hasInit()) {
              auto row = identity(slot(v->getInit()));
              row["alias"] = row["written"] = state.usr(v);
              add("fd_assignment", std::move(row));
            }
            if (auto *alias = decl(v->getInit())) add("pass", Object{{"object", state.usr(alias)}});
            if (v->getType()->isPointerType() && v->hasInit()) {
              auto row = identity(cursorSlot(v->getInit()));
              row["object"] = state.usr(v);
              add("bind_pointer", std::move(row));
            }
          }
        }
      }
    }
    Array externalLogs;
    bool forwarder = pureAllocator(fn, externalLogs);
    Object result{{"operations", std::move(rows)}, {"pure_allocator", forwarder && externalLogs.empty()}};
    auto effect = lockForwarder(fn);
    if (!effect.empty()) result["lock_forwarder"] = std::move(effect);
    else if (!state.context->getLangOpts().CPlusPlus) {
      // A read-only C helper (including a verified diagnostic body) can
      // precede an access without making the caller's lockset unknown.
      bool output = false;
      if (diagnosticBody(fn->getBody(), output, 0)) result["lock_neutral_body"] = true;
    }
    if (forwarder && !externalLogs.empty()) result["allocator_diagnostics"] = std::move(externalLogs);
    return result;
  }
};
