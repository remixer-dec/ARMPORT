import json

import pytest

from armport.errors import InputError
from armport.sr_qualify import census_binding_from_summary, census_bindings_for
from armport.sr_qualify_int import FMODEX_INTEGER_BINDING, INTEGER_BINDINGS


def _write_census(tmp_path, *, library="libUnrealEngine3.so", decision="PASS", accepted=3566559):
    census = tmp_path / "instances.jsonl"
    census.write_text(json.dumps({"library": library, "exemplar_pcs": [0x6DA9F8]}) + "\n", encoding="utf-8")
    summary = {
        "schema_version": 1,
        "status": "passed",
        "library": library,
        "census_id": "ab" * 32,
        "counts": {"accepted_exact_pcs": accepted},
        "gate": {"decision": decision, "failed": []},
    }
    (tmp_path / "census-summary.json").write_text(json.dumps(summary), encoding="utf-8")
    return census


def test_binding_is_derived_from_accepted_census_summary(tmp_path):
    binding = census_binding_from_summary(_write_census(tmp_path))

    assert binding.library == "libUnrealEngine3.so"
    assert binding.accepted_pc_count == 3566559
    assert binding.fallback_pc_count == 0
    assert binding.census_identity == "sr-0.4-census-UnrealEngine3-" + "ab" * 8 + "-accepted"


def test_rejected_census_summary_is_not_bound(tmp_path):
    with pytest.raises(InputError, match="not an accepted census"):
        census_binding_from_summary(_write_census(tmp_path, decision="FAIL"))


def test_census_bindings_extend_fixed_map_without_replacing_fixed_entries(tmp_path):
    dmtest_dir = tmp_path / "dmtest"
    dmtest_dir.mkdir()
    dmtest = _write_census(dmtest_dir)
    fixed_census = tmp_path / "fixed.jsonl"
    fixed_census.write_text(json.dumps({"library": "libfmodex.so"}) + "\n", encoding="utf-8")

    merged = census_bindings_for([dmtest, fixed_census], INTEGER_BINDINGS)

    assert merged["libfmodex.so"] is FMODEX_INTEGER_BINDING
    assert merged["libUnrealEngine3.so"].accepted_pc_count == 3566559
    assert set(INTEGER_BINDINGS) <= set(merged)


def test_rebuilt_support_census_derives_its_own_binding(tmp_path):
    from armport.sr_qualify_int import SUPPORT_INTEGER_BINDING

    support = _write_census(tmp_path, library="libsr_guest_support.so", accepted=108)

    merged = census_bindings_for([support], INTEGER_BINDINGS)

    assert merged["libsr_guest_support.so"] is not SUPPORT_INTEGER_BINDING
    assert merged["libsr_guest_support.so"].accepted_pc_count == 108
    assert merged["libsr_guest_support.so"].link_address_bias == SUPPORT_INTEGER_BINDING.link_address_bias
    assert merged["libsr_guest_support.so"].guest_pc(0x1500) == 0x16001500


@pytest.mark.parametrize('bias', [0, 0x18000000])
def test_rebuilt_census_explicit_relocation_overrides_library_default(tmp_path, bias):
    support = _write_census(tmp_path, library='libsr_guest_support.so', accepted=108)
    binding = census_bindings_for([support], INTEGER_BINDINGS,
        link_address_bias={'libsr_guest_support.so': bias})['libsr_guest_support.so']
    assert binding.guest_pc(0x1500) == bias + 0x1500
    assert binding.accepted_pc_count == 108
