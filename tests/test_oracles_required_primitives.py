"""Per-use primitive inlining (G3b): a plugin inlines only the primitives its oracles USE.

* A format module may expose ``required_primitives(params, key_lengths)``; the inliner
  calls it for every use (spec params + the recipe's candidate key lengths) and inlines the
  union, in ``REQUIRES_PRIMITIVES`` order. Without the hook, with an unknown use (a sample,
  no key lengths) or a hook that refuses the params, it inlines ``REQUIRES_PRIMITIVES``.
* ``derived-state``: chacha + chacha_state_proof only for a ``chacha20-keystream`` chain.
* ``packet-residue``: ssh needs chacha only for a 64-byte key under role ``auto``;
  wireguard needs chacha + residue_proof.
* A recipe's bundle follows its specs; a trimmed bundle still verifies and loads.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from memdiver.architect import vol3_recipe as vr
from memdiver.oracles import embed, get_format
from memdiver.oracles.formats import derived_state as ds
from memdiver.oracles.formats import packet_residue as pr

FULL_DS = ds.REQUIRES_PRIMITIVES
FULL_PR = pr.REQUIRES_PRIMITIVES


@pytest.mark.parametrize("params,expected", [
    ({"chain": "aes"}, ("aes", "hkdf_midstate", "state_proof")),
    ({"chain": "hmac-sha256"}, ("aes", "hkdf_midstate", "state_proof")),
    ({"chain": "hkdf-sha256:info"}, ("aes", "hkdf_midstate", "state_proof")),
    ({}, ("aes", "hkdf_midstate", "state_proof")),  # the default chain is aes
    ({"chain": "chacha20-keystream"}, ("chacha", "chacha_state_proof")),
])
def test_derived_state_needs_chacha_only_for_its_chacha_chain(params, expected):
    assert ds.required_primitives(params, (32,)) == expected


def test_derived_state_hook_refuses_an_unknown_chain():
    with pytest.raises(ValueError):
        ds.required_primitives({"chain": "nope"}, (32,))


@pytest.mark.parametrize("params,lengths,expected", [
    ({"protocol": "ssh"}, (16, 32), ("aes", "residue_proof")),
    ({"protocol": "ssh"}, (32, 64), ("aes", "residue_proof", "chacha")),
    ({"protocol": "ssh"}, (64,), ("residue_proof", "chacha")),
    ({}, (64,), ("residue_proof", "chacha")),  # ssh is the default protocol
    ({"protocol": "ssh", "role": "enc"}, (64,), ("aes", "residue_proof")),
    ({"protocol": "wireguard"}, (32,), ("residue_proof", "chacha")),
])
def test_packet_residue_needs_chacha_only_for_its_chacha_modes(params, lengths, expected):
    assert pr.required_primitives(params, lengths) == expected


def test_every_hook_result_is_within_the_declared_primitives():
    for params in ({"chain": c} for c in ds.CHAINS):
        assert set(ds.required_primitives(params, (32, 64))) <= set(FULL_DS)
    for protocol in pr.PROTOCOLS:
        assert set(pr.required_primitives({"protocol": protocol}, (16, 32, 64))) <= set(FULL_PR)


def test_inliner_unions_uses_in_declared_order():
    module = get_format(ds.KIND)
    uses = [({"chain": "chacha20-keystream"}, (64,)), ({"chain": "aes"}, (32,))]
    assert embed.required_primitives(module, uses) == FULL_DS
    assert embed.required_primitives(module, uses[1:]) == ("aes", "hkdf_midstate", "state_proof")


@pytest.mark.parametrize("uses", [
    None, [], [(None, (32,))], [({"chain": "aes"}, ())], [({"chain": "nope"}, (32,))]])
def test_inliner_falls_back_to_the_declared_primitives(uses):
    assert embed.required_primitives(get_format(ds.KIND), uses) == FULL_DS


def test_a_module_without_the_hook_keeps_its_declared_primitives():
    module = SimpleNamespace(REQUIRES_PRIMITIVES=("aes", "chacha"))
    assert embed.required_primitives(module, [({"x": 1}, (32,))]) == ("aes", "chacha")


def test_inline_source_without_uses_is_unchanged():
    assert embed.inline_source(ds.KIND) == embed.inline_source(ds.KIND, uses=None)
    names = [p.name for p in embed.inline_source(ds.KIND).primitives]
    assert tuple(names) == FULL_DS


def test_a_trimmed_bundle_verifies_and_loads():
    inlined = embed.inline_source(ds.KIND, uses=[({"chain": "aes"}, (32,))])
    bundle = embed.render_bundle([inlined])
    assert embed.verify_inlined(bundle)
    namespace: dict = {}
    exec(compile(bundle, "<bundle>", "exec"), namespace)  # nosec B102 - our own bundle
    module = namespace["load_inlined"](ds.KIND, namespace[embed.BUNDLE_SOURCES_NAME])
    assert module.aes is not None and not hasattr(module, "chacha")
    verdict = module.build_oracle({"chain": "chacha20-keystream"}, None).verify(b"\x01" * 32, {})
    assert verdict["status"] == "error" and "not available" in verdict["detail"]


def _recipe(chains, key_length=32, path_lengths=()):
    specs = {label: tuple(vr.OracleSpec(kind, params) for kind, params in chain)
             for label, chain in chains.items()}
    paths = [{"label": label, "module": "m", "module_offset": 0, "hops": [],
              "key_length": length} for label, length in zip(chains, path_lengths)]
    first = next(iter(specs.values()))[0]
    locators = (vr.Locator("entropy", {}),) if not paths else (
        vr.Locator("pointer_path", {"paths": paths}),)
    return SimpleNamespace(oracle=first, label_oracles=specs, decoder=vr.Decoder(0, key_length),
                           locators=locators,
                           oracle_specs=lambda: [first] + [
                               s for chain in specs.values() for s in chain],
                           oracle_kinds=lambda: list(dict.fromkeys(
                               s.kind for chain in specs.values() for s in chain)))


AES_SSH = {"enc_c2s": [("derived-state", {"chain": "aes"}), ("packet-residue", {"protocol": "ssh"})],
           "mac_c2s": [("derived-state", {"chain": "hmac-sha256"}),
                       ("packet-residue", {"protocol": "ssh"})]}
CHACHA_SSH = {"enc_c2s": [("derived-state", {"chain": "chacha20-keystream"}),
                          ("packet-residue", {"protocol": "ssh"})]}


def _primitives(bundle):
    return [block.kind.split(":", 1)[1] for block in embed.extract_inlined(bundle)
            if block.kind.startswith("primitive:")]


def test_an_aes_ssh_recipe_inlines_no_chacha():
    bundle = vr.oracle_bundle(_recipe(AES_SSH, 32, (32, 32)))
    assert _primitives(bundle) == ["aes", "hkdf_midstate", "state_proof", "residue_proof"]


def test_a_chacha_ssh_recipe_inlines_chacha_but_no_aes_state():
    bundle = vr.oracle_bundle(_recipe(CHACHA_SSH, 64, (64,)))
    assert _primitives(bundle) == ["chacha", "chacha_state_proof", "residue_proof"]


def test_a_sampled_spec_inlines_every_declared_primitive():
    recipe = _recipe(AES_SSH, 32, (32, 32))
    sample = vr.OracleSample.from_bytes(ds.make_sample(chain="aes"))
    recipe.label_oracles["enc_c2s"] = (vr.OracleSpec("derived-state", {}, sample),)
    assert set(FULL_DS) <= set(_primitives(vr.oracle_bundle(recipe)))
