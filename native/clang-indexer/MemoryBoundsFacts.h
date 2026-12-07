#pragma once

// Keep expression identities tied to the AST and blocks of this function's CFG.
class MemoryBoundsFacts {
  State &state;
  const FunctionDecl *function;
  llvm::DenseMap<const Stmt *, unsigned> blocks;
  Object layouts, arrays, locals;
  Array scalarEffects, statusUses;
  Array sizes, arithmetic, casts, derefs, offsets, calls, comparisons, assignments, returns, nullExits;

  // Exact same-TU C wrapper. The call site can then own an allocation whose
  // size comes from its actual argument even without a configured API name.
  int forwardedExtent(const FunctionDecl *decl) const {
    if (!decl || state.context->getLangOpts().CPlusPlus || decl->hasAttrs() ||
        !decl->getReturnType()->isPointerType()) return -1;
    auto *definition = decl->getDefinition();
    if (!definition || definition->hasExternalFormalLinkage() || definition->hasAttrs()) return -1;
    auto *body = dyn_cast_or_null<CompoundStmt>(definition->getBody());
    if (!body || body->size() != 1) return -1;
    auto *ret = dyn_cast<ReturnStmt>(body->body_front());
    if (!ret || !ret->getRetValue()) return -1;
    auto *call = dyn_cast<CallExpr>(pointerIdentity(ret->getRetValue()));
    if (!call || !call->getDirectCallee()) return -1;
    auto *primitive = call->getDirectCallee();
    if (!state.sm->isInSystemHeader(primitive->getLocation()) || primitive->hasBody()) return -1;
    const Expr *actual = nullptr;
    if (primitive->getNameAsString() == "malloc" && call->getNumArgs() == 1) {
      actual = call->getArg(0);
    } else if (primitive->getNameAsString() == "calloc" && call->getNumArgs() == 2) {
      for (unsigned i = 0; i < 2; ++i) {
        auto count = call->getArg(i)->getIntegerConstantExpr(*state.context);
        if (count && *count == 1) actual = call->getArg(1 - i);
      }
    }
    if (!actual) return -1;
    auto *ref = dyn_cast<DeclRefExpr>(actual->IgnoreParenImpCasts());
    if (!ref || !state.context->hasSameUnqualifiedType(actual->getType(), ref->getType())) return -1;
    for (unsigned i = 0; i < definition->getNumParams(); ++i)
      if (definition->getParamDecl(i) == ref->getDecl()) return static_cast<int>(i);
    return -1;
  }
  Object typeFacts(QualType type) const {
    Object out{{"type", type.getCanonicalType().getAsString()}, {"is_pointer", type->isPointerType()},
               {"is_unsigned", type->isUnsignedIntegerType()}};
    if (type->isIntegerType() && !type->isDependentType() && !type->isIncompleteType())
      out["bits"] = static_cast<int64_t>(state.context->getTypeSize(type));
    return out;
  }
  static const Expr *pointerIdentity(const Expr *expr) {
    expr = expr->IgnoreParenImpCasts();
    while (const auto *cast = dyn_cast<ExplicitCastExpr>(expr)) {
      if (!cast->getType()->isPointerType() || !cast->getSubExpr()->getType()->isPointerType() ||
          (cast->getCastKind() != CK_BitCast && cast->getCastKind() != CK_NoOp)) break;
      expr = cast->getSubExpr()->IgnoreParenImpCasts();
    }
    return expr;
  }
  static const ValueDecl *declOf(const Expr *expr) {
    expr = pointerIdentity(expr);
    if (auto *ref = dyn_cast<DeclRefExpr>(expr)) return ref->getDecl();
    if (auto *member = dyn_cast<MemberExpr>(expr)) return member->getMemberDecl();
    return nullptr;
  }
  void pointerInputs(const Expr *expr, Array &inputs) const {
    expr = pointerIdentity(expr);
    if (auto *init = dyn_cast<InitListExpr>(expr)) {
      for (auto *item : init->inits()) pointerInputs(item, inputs);
    } else if (auto *binary = dyn_cast<BinaryOperator>(expr)) {
      if (binary->getType()->isPointerType() && binary->isAdditiveOp()) {
        pointerInputs(binary->getLHS(), inputs);
        pointerInputs(binary->getRHS(), inputs);
      }
    } else if (auto *unary = dyn_cast<UnaryOperator>(expr)) {
      if (unary->getOpcode() == UO_AddrOf) {
        if (auto *decl = declOf(unary->getSubExpr())) inputs.push_back(state.usr(decl));
      }
    } else if (expr->getType()->isPointerType()) {
      if (auto *decl = declOf(expr)) inputs.push_back(state.usr(decl));
    }
  }
  Object operand(const Expr *expr) const {
    Object out = typeFacts(expr->getType());
    auto *inner = pointerIdentity(expr);
    if (inner->getType()->isIntegerType()) out["operand_type"] = typeFacts(inner->getType());
    out["kind"] = inner->getStmtClassName();
    if (isa<InitListExpr>(inner) || isa<BinaryOperator>(inner) || isa<UnaryOperator>(inner)) {
      Array inputs;
      pointerInputs(inner, inputs);
      if (!inputs.empty()) out["pointer_inputs"] = std::move(inputs);
    }
    const auto loc = inner->getBeginLoc();
    if (loc.isMacroID()) {
      if (inner->isNullPointerConstant(*state.context, Expr::NPC_ValueDependentIsNotNull)
          != Expr::NPCK_NotNull)
        out["null_pointer_constant"] = true;
      Token written;
      if (!Lexer::getRawToken(state.sm->getExpansionLoc(loc), written, *state.sm,
                              state.context->getLangOpts(), true) && written.is(tok::raw_identifier))
        out["macro_name"] = written.getRawIdentifier().str();
    }
    if (loc.isMacroID() && state.sm->isInSystemHeader(state.sm->getSpellingLoc(loc))) {
      auto name = Lexer::getImmediateMacroName(loc, *state.sm, state.context->getLangOpts());
      if (name == "SIG_IGN" || name == "SIG_DFL") out["signal_handler_macro"] = name.str();
    }
    if (auto *decl = declOf(inner)) {
      out["usr"] = state.usr(decl);
      out["name"] = decl->getNameAsString();
      if (isa<FunctionDecl>(decl)) out["function_reference"] = true;
      if (auto *var = dyn_cast<VarDecl>(decl))
        out["storage"] = isa<ParmVarDecl>(var) ? "parameter" : var->hasGlobalStorage() ? "persistent" : "local";
    }
    if (auto *address = dyn_cast<UnaryOperator>(inner)) {
      out["op"] = UnaryOperator::getOpcodeStr(address->getOpcode()).str();
      if (auto *decl = declOf(address->getSubExpr())) out["operand_usr"] = state.usr(decl);
    }
    if (auto *ptr = expr->getType()->getAs<PointerType>()) {
      auto element = ptr->getPointeeType();
      if (element->isObjectType() && !element->isDependentType() && !element->isIncompleteType()
          && element->isConstantSizeType())
        out["pointee_byte_size"] = state.context->getTypeSizeInChars(element).getQuantity();
    }
    if (isa<CallExpr>(inner) || isa<CXXNewExpr>(inner) || isa<BinaryOperator>(inner))
      out["offset"] = state.location(inner->getBeginLoc()).offset;
    if (auto *member = dyn_cast<MemberExpr>(inner)) out["base"] = operand(member->getBase());
    if (auto *lit = dyn_cast<StringLiteral>(inner)) out["literal_bytes"] = lit->getByteLength() + lit->getCharByteWidth();
    if (expr->getType()->isIntegerType() && !expr->isValueDependent() && !expr->isTypeDependent()) {
      if (auto value = expr->getIntegerConstantExpr(*state.context)) {
        llvm::SmallString<40> decimal;
        value->toString(decimal, 10);
        out["constant"] = decimal.str().str();
      }
    }
    return out;
  }
  void array(const ValueDecl *decl) {
    const auto *array = state.context->getAsConstantArrayType(decl->getType());
    if (!array || array->getElementType()->isDependentType() || array->getElementType()->isIncompleteType()) return;
    const std::string usr = state.usr(decl);
    if (usr.empty() || arrays.get(usr)) return;
    arrays[usr] = Object{{"usr", usr}, {"name", decl->getNameAsString()},
      {"location", state.location(decl->getLocation()).json()},
      {"element_type", array->getElementType().getCanonicalType().getAsString()},
      {"count", array->getSize().getLimitedValue()},
      {"byte_size", state.context->getTypeSizeInChars(decl->getType()).getQuantity()},
      {"is_char_array", array->getElementType()->isAnyCharacterType()}};
  }
  void layout(QualType type) {
    while (type->isPointerType() || type->isReferenceType() || type->isArrayType()) {
      if (auto *arr = state.context->getAsArrayType(type)) type = arr->getElementType();
      else type = type->getPointeeType();
    }
    const auto *record = type->getAsRecordDecl();
    if (!record) return;
    const auto key = state.usr(record);
    if (key.empty() || layouts.get(key)) return;
    record = record->getDefinition();
    const bool complete = record && !record->isInvalidDecl() && !record->isDependentContext();
    layouts[key] = Object{{"is_complete", complete}};
    if (!complete) return;
    Array fields;
    for (const auto *field : record->fields()) {
      QualType ft = field->getType();
      const auto *nested = ft->getAsRecordDecl();
      std::string kind = ft->isPointerType() ? "pointer" :
        state.context->getAsConstantArrayType(ft) ? "fixed_array" :
        nested ? (nested->isUnion() ? "union" : "record") : ft->isScalarType() ? "scalar" : "unknown";
      fields.push_back(Object{{"name", field->getNameAsString()}, {"usr", state.usr(field)},
        {"type", ft.getCanonicalType().getAsString()}, {"kind", kind}});
      array(field);
      if (nested || ft->isArrayType()) layout(ft);
    }
    layouts[key] = Object{{"is_complete", true}, {"name", record->getNameAsString()},
                          {"is_union", record->isUnion()}, {"fields", std::move(fields)}};
  }
  void walk(const Stmt *stmt, int block, StringRef access = "read", Object context = {}) {
    if (!stmt || isa<LambdaExpr>(stmt)) return;
    auto found = blocks.find(stmt);
    if (found != blocks.end()) block = found->second;
    Object site{{"block", block}, {"location", state.location(stmt->getBeginLoc()).json()},
                {"end", state.location(stmt->getEndLoc()).json()}};
    if (auto *ds = dyn_cast<DeclStmt>(stmt)) {
      for (auto *d : ds->decls()) if (auto *var = dyn_cast<VarDecl>(d)) {
        layout(var->getType());
        array(var);
        if (!var->hasInit() && var->hasLocalStorage()) {
          auto key = state.usr(var);
          locals[key] = Object{{"id", key}, {"name", var->getNameAsString()},
            {"type", var->getType().getCanonicalType().getAsString()}, {"is_scalar", var->getType()->isScalarType()},
            {"is_pointer", var->getType()->isPointerType()}, {"decl_block", block},
            {"location", state.location(var->getLocation()).json()}, {"accesses", Array{}}};
        }
        if (var->hasInit()) {
          auto row = site;
          row["target_usr"] = state.usr(var);
          row["left"] = Object{{"usr", state.usr(var)}, {"name", var->getNameAsString()},
            {"storage", var->hasGlobalStorage() ? "persistent" : "local"}};
          row["value"] = operand(var->getInit());
          assignments.push_back(std::move(row));
          walk(var->getInit(), block, "read", Object{{"kind", "assignment"}, {"target_usr", state.usr(var)}});
        }
      }
      return;
    }
    if (auto *ref = dyn_cast<DeclRefExpr>(stmt)) {
      if (auto *var = dyn_cast<VarDecl>(ref->getDecl())) {
        array(var);
        if (var->hasLocalStorage() && var->getType()->isSignedIntegerType() && access != "write") {
          Object use(site);
          use["usr"] = state.usr(var);
          use["access"] = access.str();
          statusUses.push_back(std::move(use));
        }
        if (access == "address_taken" || access == "read_write") {
          Object effect(site);
          effect["usr"] = state.usr(var);
          effect["kind"] = access.str();
          scalarEffects.push_back(std::move(effect));
        }
        if (auto *local = locals.getObject(state.usr(var))) {
          site["kind"] = access.str();
          local->getArray("accesses")->push_back(std::move(site));
        }
      }
      return;
    }
    if (auto *trait = dyn_cast<UnaryExprOrTypeTraitExpr>(stmt)) {
      if (trait->getKind() == UETT_SizeOf) {
        auto type = trait->getTypeOfArgument();
        if (!type->isDependentType() && !type->isIncompleteType() && type->isConstantSizeType()
            && !type->isFunctionType() && !type->isVoidType()) {
          site["operand"] = typeFacts(type);
          site["byte_size"] = state.context->getTypeSizeInChars(type).getQuantity();
          site["context"] = Object(context);
          if (!trait->isArgumentType()) site["value"] = operand(trait->getArgumentExpr());
          sizes.push_back(std::move(site));
        }
      }
      return;
    }
    if (auto *branch = dyn_cast<IfStmt>(stmt)) {
      const auto *test = dyn_cast<UnaryOperator>(branch->getCond()->IgnoreParenImpCasts());
      const Stmt *taken = branch->getThen();
      if (const auto *compound = dyn_cast<CompoundStmt>(taken))
        taken = compound->size() == 1 ? compound->body_front() : nullptr;
      const auto *ret = dyn_cast_or_null<ReturnStmt>(taken);
      if (!branch->getElse() && !branch->getInit() && !branch->getConditionVariable() &&
          test && test->getOpcode() == UO_LNot && ret && !ret->getRetValue()) {
        const auto *ref = dyn_cast<DeclRefExpr>(test->getSubExpr()->IgnoreParenImpCasts());
        if (ref && ref->getType()->isPointerType())
          nullExits.push_back(Object{{"usr", state.usr(ref->getDecl())},
            {"condition", state.location(test->getBeginLoc()).json()},
            {"return", state.location(ret->getBeginLoc()).json()}});
      }
    }
    if (auto *call = dyn_cast<CallExpr>(stmt)) {
      const auto *callee = call->getDirectCallee();
      site["callee_usr"] = state.usr(callee);
      int extent = forwardedExtent(callee);
      if (extent >= 0) site["forwarded_allocation_extent"] = extent;
      site["callee"] = callee ? callee->getNameAsString() : "";
      if (callee && state.sm->isInSystemHeader(callee->getLocation())) {
        auto name = callee->getNameAsString();
        if (name == "close" || name == "free" || name == "fclose" || name == "closedir" ||
            name == "pthread_mutex_unlock" || name == "pthread_rwlock_unlock")
          site["release_argument"] = 0;
        if (name == "memcpy" || name == "memmove" || name == "memset" || name == "strcpy")
          site["output_argument"] = 0;
        if (name == "read" || name == "recv" || name == "pread") site["output_argument"] = 1;
      }
      site["result"] = typeFacts(call->getType());
      auto parents = state.context->getParents(*call);
      site["discarded_statement"] = parents.size() == 1 && parents[0].get<CompoundStmt>();
      site["context"] = Object(context);
      Array args;
      for (unsigned i = 0; i < call->getNumArgs(); ++i) {
        auto *arg = call->getArg(i);
        args.push_back(operand(arg));
        walk(arg, block, "read", Object{{"kind", "call_argument"}, {"index", i},
             {"callee_usr", state.usr(callee)}, {"location", state.location(call->getBeginLoc()).json()}});
      }
      site["arguments"] = std::move(args);
      calls.push_back(std::move(site));
      return;
    }
    if (auto *ret = dyn_cast<ReturnStmt>(stmt)) {
      if (auto *value = ret->getRetValue()) {
        site["value"] = operand(value);
        returns.push_back(Object(site));
        walk(value, block, "read", Object{{"kind", "return"}});
      }
      return;
    }
    if (auto *cast = dyn_cast<CastExpr>(stmt)) {
      auto from = cast->getSubExpr()->getType(), to = cast->getType();
      if (from->isIntegerType() && to->isIntegerType() && !from->isDependentType() &&
          !to->isDependentType() && !from->isIncompleteType() && !to->isIncompleteType() &&
          (from->isUnsignedIntegerType() != to->isUnsignedIntegerType() ||
           state.context->getTypeSize(from) > state.context->getTypeSize(to))) {
        site["from"] = operand(cast->getSubExpr());
        site["to"] = typeFacts(to);
        site["context"] = Object(context);
        casts.push_back(std::move(site));
      }
    }
    if (auto *op = dyn_cast<BinaryOperator>(stmt)) {
      site["op"] = op->getOpcodeStr().str();
      site["left"] = operand(op->getLHS());
      site["right"] = operand(op->getRHS());
      site["result"] = typeFacts(op->getType());
      site["context"] = Object(context);
      if (op->isComparisonOp()) comparisons.push_back(Object(site));
      if (op->getOpcode() == BO_Add || op->getOpcode() == BO_Sub || op->getOpcode() == BO_Mul) {
        if (op->getType()->isPointerType()) offsets.push_back(Object(site));
        else arithmetic.push_back(Object(site));
      }
      if (op->isAssignmentOp()) {
        site["target_usr"] = state.usr(declOf(op->getLHS()));
        site["value"] = operand(op->getRHS());
        assignments.push_back(std::move(site));
        walk(op->getLHS(), block, op->isCompoundAssignmentOp() ? "read_write" : "write");
        walk(op->getRHS(), block, "read", Object{{"kind", "assignment"}, {"target_usr", state.usr(declOf(op->getLHS()))},
          {"target", operand(op->getLHS())}, {"target_text", state.text(op->getLHS()->getSourceRange())}});
        return;
      }
    }
    if (auto *idx = dyn_cast<ArraySubscriptExpr>(stmt)) {
      site["kind"] = "subscript";
      site["base"] = operand(idx->getBase());
      site["index"] = operand(idx->getIdx());
      site["access"] = access.str();
      derefs.push_back(std::move(site));
      walk(idx->getBase(), block);
      walk(idx->getIdx(), block, "read", Object{{"kind", "array_index"}});
      return;
    }
    if (auto *member = dyn_cast<MemberExpr>(stmt)) {
      layout(member->getBase()->getType());
      if (member->isArrow()) {
        site["kind"] = "arrow";
        site["base"] = operand(member->getBase());
        site["member_usr"] = state.usr(member->getMemberDecl());
        site["access"] = access.str();
        derefs.push_back(std::move(site));
      }
      walk(member->getBase(), block, member->isArrow() ? "read" :
           (access == "write" ? "member_write" : access));
      return;
    }
    if (auto *unary = dyn_cast<UnaryOperator>(stmt)) {
      site["base"] = operand(unary->getSubExpr());
      if (unary->getOpcode() == UO_Deref) {
        site["kind"] = "deref";
        site["access"] = access.str();
        derefs.push_back(std::move(site));
      }
      if (unary->isIncrementDecrementOp() && unary->getType()->isPointerType()) {
        site["op"] = UnaryOperator::getOpcodeStr(unary->getOpcode()).str();
        offsets.push_back(std::move(site));
      }
      walk(unary->getSubExpr(), block, unary->getOpcode() == UO_AddrOf ? "address_taken" :
           unary->isIncrementDecrementOp() ? "read_write" : "read", context);
      return;
    }
    for (const auto *child : stmt->children()) walk(child, block, access, context);
  }
public:
  MemoryBoundsFacts(State &s, const FunctionDecl *fn) : state(s), function(fn) {}
  Object collect(const CFG *cfg) {
    if (cfg) for (const auto *block : *cfg) {
      for (const auto &element : *block)
        if (auto stmt = element.getAs<CFGStmt>()) blocks[stmt->getStmt()] = block->getBlockID();
      if (auto *cond = block->getTerminatorCondition()) blocks[cond] = block->getBlockID();
    }
    for (auto *param : function->parameters()) layout(param->getType());
    walk(function->getBody(), -1);
    return Object{{"schema", "zscope.memory-bounds-facts.v1"}, {"layouts", std::move(layouts)},
      {"scalar_effects", std::move(scalarEffects)}, {"status_uses", std::move(statusUses)},
      {"array_decls", std::move(arrays)}, {"sizeof", std::move(sizes)}, {"arith_ops", std::move(arithmetic)},
      {"casts", std::move(casts)}, {"derefs", std::move(derefs)}, {"pointer_offsets", std::move(offsets)},
      {"uninit_decls", std::move(locals)}, {"calls", std::move(calls)}, {"returns", std::move(returns)}, {"null_exits", std::move(nullExits)},
      {"comparisons", std::move(comparisons)}, {"assignments", std::move(assignments)}};
  }
};
