"""Roles cannot disambiguate overloaded or file-local interface identities."""

from dataclasses import replace

from zscope.semantics.contract_compiler import derive_contracts
from zscope.semantics.contracts import ApiContract, ContractRegistry, ObjectBinding, SymbolIdentity


def overloaded():
    release = ApiContract(
        SymbolIdentity("operate", "api.cpp", "void operate(char *)"),
        "deallocator",
        ObjectBinding("argument", 0),
        source="user",
    )
    borrow = ApiContract(
        SymbolIdentity("operate", "api.cpp", "void operate(const char *)"),
        "ownership_transfer",
        ObjectBinding("argument", 0),
        source="user",
    )
    return ContractRegistry([release, borrow])


def test_role_is_not_evidence_of_the_selected_overload():
    registry = overloaded()
    assert len(registry.find("operate")) == 2
    assert not registry.match_call("operate", "deallocator", ["buffer"])
    assert registry.effect_status("operate", "deallocator", "operate(buffer)") == "unknown"
    assert registry.resolve_object("operate", "deallocator", ["buffer"]) == ""
    exact = registry.match_call(
        "operate", "deallocator", ["buffer"], signature=registry.contracts[0].symbol.signature
    )
    assert len(exact) == 1 and exact[0].applicability == "applies"
    assert not registry.match_call(
        "operate", "deallocator", ["buffer"], signature=registry.contracts[1].symbol.signature
    )


def test_same_symbol_can_still_have_multiple_effects():
    registry = overloaded()
    registry.contracts[1] = replace(registry.contracts[1], symbol=registry.contracts[0].symbol)
    assert len(registry.match_call("operate", "deallocator", ["buffer"])) == 1
    assert len(registry.match_call("operate", "ownership_transfer", ["buffer"])) == 1


def test_file_local_homonyms_require_a_file_selector():
    registry = overloaded()
    registry.contracts[1] = replace(
        registry.contracts[1], symbol=SymbolIdentity("operate", "other.cpp")
    )
    assert not registry.match_call("operate", "deallocator", ["buffer"])
    assert len(registry.match_call("operate", "deallocator", ["buffer"], file_path="api.cpp")) == 1


def test_wrapper_cannot_derive_effects_from_one_role_of_an_ambiguous_symbol():
    registry = overloaded()
    context = {
        "func_name": "wrapper",
        "file_path": "wrapper.cpp",
        "signature": "void wrapper(char *buffer)",
        "code": "void wrapper(char *buffer) { operate(buffer); }",
    }
    assert derive_contracts(context, registry) == []


def test_ambiguous_allocation_cannot_supply_size_domain_or_transitions():
    registry = overloaded()
    registry.contracts[0] = replace(
        registry.contracts[0],
        role="allocator",
        carrier=ObjectBinding("return"),
        resource_domain=ObjectBinding("argument", 0),
        resource_family="pool",
        protocol={
            "kind": "standard_api_effects",
            "allocation_extent": [{"kind": "literal", "value": 8}],
            "transitions": [
                {
                    "when": {"op": "true"},
                    "actions": [
                        {"kind": "preserve", "object": {"kind": "argument", "argument_index": 0}}
                    ],
                }
            ],
        },
    )
    assert registry.allocation_extent("operate", ["pool"]) == ""
    assert registry.acquisition_domain("operate", "operate(pool)") == ("", "")
    assert registry.resolved_transitions("operate", ["pool"]) == []


def test_scoped_project_override_does_not_hide_another_builds_builtin():
    builtin = ApiContract(
        SymbolIdentity("drop"),
        "deallocator",
        ObjectBinding("argument", 0),
        source="builtin_defaults",
    )
    local = replace(builtin, symbol=replace(builtin.symbol, build_context_id="A"), source="user")
    registry = ContractRegistry([builtin, local])
    assert registry.find("drop", build_context_id="A") == [local]
    assert registry.find("drop", build_context_id="B") == [builtin]
    assert registry.find("drop", build_context_id="") == []
    assert registry.for_context({"build_context_id": "B"}).find_for_call("drop", usr="system") == [
        builtin
    ]
    registry.shadowed_symbols.add("drop")
    assert registry.find("drop", build_context_id="B") == []


def test_release_uses_the_acquired_and_released_overload_identities():
    get = ApiContract(SymbolIdentity("get", usr="get1"), "allocator", ObjectBinding("return"))
    drop = ApiContract(
        SymbolIdentity("drop", usr="drop1"),
        "deallocator",
        ObjectBinding("argument", 0),
        pairs=(get.symbol,),
    )
    registry = ContractRegistry()
    registry.add(get)
    registry.add(drop)
    assert registry.allows("get", "drop")
    assert not registry.allows_call("get", "drop")
    registry.add(replace(get, symbol=replace(get.symbol, usr="get2")))
    registry.add(replace(drop, symbol=replace(drop.symbol, usr="drop2"), pairs=()))
    assert not registry.allows("get", "drop")
    for a, r, expected in [
        ("get1", "drop1", "applies"),
        ("get2", "drop1", "unknown"),
        ("get1", "drop2", "unknown"),
        ("", "drop1", "unknown"),
        ("get1", "", "unknown"),
    ]:
        assert (
            registry.release_status(
                "get", "drop", ["p"], acquired_object="p", acquire_usr=a, release_usr=r
            )
            == expected
        )


def test_registry_version_tracks_pair_authority_and_in_place_edits():
    from zscope.semantics.contracts import ApiPair

    pair = ApiPair(SymbolIdentity("get"), SymbolIdentity("drop"), source="user")
    registry = ContractRegistry(pairs=[pair])
    first = registry.version
    assert registry.allows("get", "drop")
    registry.pairs[0] = replace(pair, source="inferred:model")
    assert registry.version != first
    assert not registry.allows("get", "drop")
    registry.pairs[0] = replace(pair, evidence=["display only"])
    assert registry.version == first
    registry.shadowed_symbols.add("other")
    assert registry.version != first
    contract = ApiContract(
        pair.release,
        "deallocator",
        ObjectBinding("argument", 0),
        protocol={"transitions": [{"enabled": 1}]},
    )
    registry.add(contract)
    before = registry.version
    contract.protocol["transitions"][0]["enabled"] = True
    assert registry.version != before


def test_guarded_pool_variants_coexist_and_an_explicit_refresh_retires_old_edges():
    get = SymbolIdentity("get")
    base = ApiContract(
        SymbolIdentity("drop"),
        "deallocator",
        ObjectBinding("argument", 0),
        resource_domain=ObjectBinding("argument", 1),
        pairs=(get,),
    )
    other = replace(
        base, resource_domain=ObjectBinding("argument", 2), pairs=(SymbolIdentity("other"),)
    )
    registry = ContractRegistry()
    registry.add(base)
    registry.add(other)
    registry.add(other)
    assert registry.find("drop") == [base, other]
    registry.add(replace(base, pairs=()), replace_slot=True)
    assert len(registry.find("drop")) == 1
    assert not registry.releases("get") and not registry.releases("other")


def test_text_release_agrees_on_alias_and_pool_and_handles_repeated_calls():
    from zscope.semantics.contract_conditions import compare

    drop = ApiContract(
        SymbolIdentity("drop"),
        "deallocator",
        ObjectBinding("argument", 0),
        pairs=(SymbolIdentity("get"),),
        resource_domain=ObjectBinding("argument", 1),
        preconditions=compare({"kind": "argument", "index": 0}, "!=", None),
    )
    registry = ContractRegistry()
    registry.add(drop)
    resolve = {"alias": "p"}.get
    for method in (registry.release_in_text, registry.release_possibility_in_text):

        def query(text):
            return method(
                "get",
                "drop",
                text,
                "p",
                acquired_domain="pool",
                object_resolver=lambda value: resolve(value, value),
            )

        assert query("drop(alias, pool);") == "applies"
        assert query("drop(p, other);") == "does_not_apply"
        assert query("drop(q, pool); drop(alias, pool);") == "applies"
        assert query("drop(q, pool); if (flag) drop(alias, pool);") == "unknown"
    assert registry.calls_in_text({"drop", "free"}, "drop(get(x, y), pool); free(b);") == [
        ("drop", ["get(x,y)", "pool"]),
        ("free", ["b"]),
    ]
    for text in ("drop(a); if (flag) free(b);", "drop(a) && free(b);", "drop(free(b));"):
        assert registry.calls_in_text({"drop", "free"}, text) == []
    assert registry.call_arguments("drop", "drop(first); drop(second);") is None
    assert registry.call_arguments("drop", "drop(get(x, y), pool)") == ["get(x,y)", "pool"]
    assert (
        registry.effect_status(
            "drop", "deallocator", "drop(q, pool); drop(p, pool);", object_name="p", acquired=True
        )
        == "applies"
    )


def test_contrary_published_variant_keeps_release_unknown_in_either_order():
    always = {"op": "true"}
    base = ApiContract(
        SymbolIdentity("drop"),
        "deallocator",
        ObjectBinding("argument", 0),
        pairs=(SymbolIdentity("get"),),
        effect_cases=[{"when": always, "effect": "applies"}],
    )
    contrary = replace(base, effect_cases=[{"when": always, "effect": "no_effect"}])
    for variants in [(base, contrary), (contrary, base)]:
        registry = ContractRegistry()
        for variant in variants:
            registry.add(variant)
        assert len(registry.find("drop")) == 2
        assert registry.release_status("get", "drop", ["p"], acquired_object="p") == "unknown"


def test_a_pair_from_one_pool_variant_cannot_authorize_another():
    base = ApiContract(
        SymbolIdentity("drop"),
        "deallocator",
        ObjectBinding("argument", 0),
        resource_domain=ObjectBinding("argument", 1),
        pairs=(SymbolIdentity("get"),),
    )
    registry = ContractRegistry()
    registry.add(base)
    registry.add(
        replace(
            base, resource_domain=ObjectBinding("argument", 2), pairs=(SymbolIdentity("other"),)
        )
    )
    for acquire, left, right in [("get", "pool", "wrong"), ("other", "wrong", "pool")]:
        assert not registry.allows_call(acquire, "drop")

        def status(pool1, pool2):
            return registry.release_status(
                acquire, "drop", ["p", pool1, pool2], acquired_object="p", acquired_domain="pool"
            )

        assert status(left, right) == "applies"
        assert status(right, left) == "unknown"
        assert status("pool", "pool") == "unknown"


def test_pool_variant_checks_its_own_edge_and_both_native_endpoints():
    registry = ContractRegistry()
    get = ApiContract(SymbolIdentity("get", usr="get1"), "allocator", ObjectBinding("return"))
    registry.add(get)
    other = replace(get, symbol=replace(get.symbol, usr="get2"))
    registry.add(other)
    drop = ApiContract(
        SymbolIdentity("drop", usr="drop1"),
        "deallocator",
        ObjectBinding("argument", 0),
        pairs=(get.symbol,),
        resource_domain=ObjectBinding("argument", 1),
    )
    registry.add(drop)
    registry.add(replace(drop, pairs=(other.symbol,), resource_domain=ObjectBinding("argument", 2)))
    # Imported edges can carry a different display citation for the same authority.
    registry.pairs = [replace(edge, evidence=["updated citation"]) for edge in registry.pairs]
    for acquire_usr, release_usr, expected in [
        ("get1", "drop1", "applies"),
        ("get2", "drop1", "unknown"),
        ("", "drop1", "unknown"),
        ("get1", "", "unknown"),
        ("get1", "drop2", "unknown"),
    ]:
        assert (
            registry.release_status(
                "get",
                "drop",
                ["p", "pool", "wrong"],
                acquired_object="p",
                acquired_domain="pool",
                acquire_usr=acquire_usr,
                release_usr=release_usr,
            )
            == expected
        )


def test_builtin_edge_is_scoped_like_its_endpoints():
    from zscope.semantics.contracts import ApiPair

    get = ApiContract(
        SymbolIdentity("get"), "allocator", ObjectBinding("return"), source="builtin_defaults"
    )
    drop = ApiContract(
        SymbolIdentity("drop"),
        "deallocator",
        ObjectBinding("argument", 0),
        source="builtin_defaults",
    )
    local = replace(drop, symbol=replace(drop.symbol, build_context_id="A"), source="user")
    registry = ContractRegistry(
        [get, drop, local], [ApiPair(get.symbol, drop.symbol, source="builtin_defaults")]
    )
    assert not registry.for_context({"build_context_id": "A"}).allows_call("get", "drop")
    assert registry.for_context({"build_context_id": "B"}).allows_call("get", "drop")


def test_publication_replaces_old_guard_and_preserves_incoming_domains():
    from zscope.semantics.models import LocalPatternSemantics

    original = LocalPatternSemantics()
    old = ApiContract(
        SymbolIdentity("drop"),
        "deallocator",
        ObjectBinding("argument", 0),
        pairs=(SymbolIdentity("old_get"),),
    )
    original.contracts.add(old)
    incoming = LocalPatternSemantics()
    for index in (1, 2):
        incoming.contracts.add(
            replace(
                old,
                resource_domain=ObjectBinding("argument", index),
                pairs=(SymbolIdentity("get"),),
            )
        )
    original.merge(incoming)
    assert original.contracts.find("drop") == incoming.contracts.find("drop")
    assert not original.contracts.releases("old_get")
    assert original.contracts.releases("get") == {"drop"}


def test_matching_multiple_transitions_reads_one_live_contract_version(monkeypatch):
    contract = ApiContract(
        SymbolIdentity("op"),
        "standard_operation",
        ObjectBinding("argument", 0),
        protocol={
            "kind": "standard_api_effects",
            "transitions": [
                {
                    "when": {"op": "true"},
                    "actions": [{"kind": "preserve", "object": {"kind": "argument", "index": i}}],
                }
                for i in (0, 1)
            ],
        },
    )
    registry = ContractRegistry([contract, replace(contract, carrier=ObjectBinding("argument", 1))])
    calls = []

    def version(self):
        calls.append(self)
        return "current-version"

    monkeypatch.setattr(ContractRegistry, "version", property(version))
    matches = registry.match_call("op", "standard_operation", ["first", "second"])
    assert len(matches) == 2
    assert calls == [registry]
    for match in matches:
        assert len(match.transitions) == 4
        assert all(t["contract_version"] == match.contract_version for t in match.transitions)
    matches[0].transitions[0]["actions"].clear()
    assert matches[1].transitions[0]["actions"]
