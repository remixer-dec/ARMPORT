"""Exact, architecture-neutral CFG records for Mproj verification units.

The compatibility builder uses this module for two purposes: preserving the
V8 acyclic-region decision byte-for-byte, and describing the larger V9
frontier (calls, returns, indirect exits, and loop backedges) without guessing
an executable contract.  Admission remains fail closed unless every outgoing
edge has an independently named boundary.
"""

from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from itertools import product
import math
import struct
from typing import Any

from .mproj_address_equations import source_entry_address_equation
from .io import stable_digest
from .mproj_bridge import MprojCacheError
from .mproj_verification_ir import (
    MprojSourceInstruction,
    mproj_cache_path_outcome,
    mproj_source_path_outcome,
)
from .mproj_cfg_models import (
    MPROJ_CFG_SCHEMA_VERSION,
    MPROJ_CFG_VERSION,
    MPROJ_DIRECTED_RECIPE_VERSION,
    MprojCfgEdge,
    MprojCfgNode,
    MprojCfgRegion,
    MprojDirectedPathRecipe,
    MprojPairedCfgProof,
    _DIRECTED_GUEST_DATA_SIZE,
)
from .mproj_cfg_graph import (
    acyclic_region_is_complete,
    build_cache_cfg_region,
    build_source_cfg_region,
    cache_control_flow_region,
    is_conditional_direct_instruction,
    pair_cfg_edge_identities,
    pair_cfg_regions,
    pair_state_bound_resolver_cfg_regions,
    pair_state_bound_return_cfg_regions,
    source_control_descriptor,
    source_control_flow_region,
    _arm_branch_condition,
    _arm_condition_holds_for_cfg,
    _normalized_boundary_kind,
    _normalized_cfg_shape,
    _normalized_edge_kind,
    _pair_normalized_cfg_edges,
    _predicated_effect_condition,
    _predicated_effect_outcome,
    _reachable_local_nodes,
    _unpredicated_mnemonic,
)
from .mproj_cfg_solver import (
    build_directed_path_recipes,
    source_directed_path_recipe_work_required,
    source_path_infeasibility_certificates,
    _DirectedEffects,
    _DirectedInputConstraints,
    _a32_expanded_immediate_carry,
    _alternative_reachability_prefixes,
    _architectural_pc_value,
    _arm_d_register_index,
    _arm_gpr_index,
    _arm_s_register_index,
    _arm_shift_value_and_carry,
    _assign_carry_arithmetic_result,
    _assign_f32_integer_path_value,
    _assign_f32_lane_value,
    _assign_f32_lane_value_uncached,
    _assign_f32_vldr_value,
    _assign_f64_register_value,
    _assign_gpr_load_value,
    _assign_multi_load_value,
    _assign_prior_store_forwarded_load,
    _assign_register_value,
    _assign_register_value_uncached,
    _condition_holds,
    _constant_f32_lane_bits,
    _constant_register_value,
    _constrained_register_value,
    _directed_affine_memory_expression,
    _directed_affine_register_expression,
    _directed_current_narrow_access,
    _directed_gpr_base_offset,
    _directed_immutable_literal_values,
    _directed_load_base_is_bounded,
    _directed_load_tagged_address,
    _directed_narrow_load_alias_ranges,
    _directed_narrow_load_can_repeat,
    _directed_narrow_load_word_alias_deltas,
    _directed_vldr_base_is_bounded,
    _effect_writes_flags,
    _effect_writes_register,
    _exact_immediate_compare_nzcv,
    _f32_arithmetic_bits,
    _f32_bits,
    _f32_compare_nzcv,
    _f32_dependency_entry_keys,
    _f32_effect_writes_lane,
    _f32_entry_candidate_values,
    _f32_evaluate_register,
    _f32_register_key,
    _f32_threshold_candidate_bits,
    _f32_value,
    _f32_writer_index,
    _future_memory_base_value,
    _future_register_comparison_boundary_values,
    _future_register_comparison_preferred_value,
    _future_shared_load_comparison_boundary_values,
    _future_transformed_comparison_input_values,
    _immutable_elf_load_value,
    _immutable_elf_value_at,
    _integer_flag_writer_nzcv,
    _invert_shifted_u32,
    _last_f32_lane_writer_index,
    _last_flag_writer_index,
    _last_register_writer_index,
    _local_flag_solution_can_discard_entry_nzcv,
    _merge_directed_recipe_inputs,
    _merge_narrow_alias_word,
    _narrow_transform_boundary_values,
    _nzcv_for_compare,
    _operand_floating_point,
    _operand_has_no_shift,
    _operand_immediate,
    _operand_register,
    _operand_shift,
    _register_depends_on_pc_literal,
    _register_is_scalar_f32_integer_result,
    _register_producer_boundary_values,
    _set_directed_load_scalar,
    _set_guest_data_scalar,
    _shift_u32,
    _solve_branch_input,
    _solve_f32_compare_input,
    _solve_f32_path_input,
    _solve_f64_compare_input,
    _solve_integer_flag_writer_input,
    _solve_shift_flag_writer_input,
    _solve_u32_product_factor,
    _unpredicated_mnemonic,
    _DIRECTED_ELF_MEMORY_TAG,
    _DIRECTED_GPR_LOAD_SLOT_STRIDE,
    _DIRECTED_GUEST_DATA_BASE,
    _DIRECTED_GUEST_STACK_BASE,
    _DIRECTED_GUEST_STACK_POINTER,
    _DIRECTED_GUEST_STACK_TAG,
    _DIRECTED_VLDR_BASE_OFFSET,
)


def normalized_cfg_effect_digest(
    region: MprojCfgRegion, *, memory_contract: str = "absent"
) -> str | None:
    """Return a side-neutral control/effect digest for a bounded CFG region.

    Linear lowering instructions are deliberately collapsed.  The digest is
    independently derived on each ISA side and describes only the part that
    static construction can prove: control shape, typed exits, and the memory
    contract class.  Register/value equivalence remains an execution proof.
    """

    shape, _ = _normalized_cfg_shape(region)
    if shape is None:
        return None
    return stable_digest(
        {
            "cfg_effect_contract": "side-neutral-basic-block-v1",
            "shape": shape,
            "memory_contract": memory_contract,
        }
    )


# Compatibility aliases keep existing callers and V8 tests stable while the
# implementation lives in this dedicated module.
_source_control_flow_region = source_control_flow_region
_cache_control_flow_region = cache_control_flow_region
_is_conditional_direct_instruction = is_conditional_direct_instruction
_acyclic_region_is_complete = acyclic_region_is_complete
_source_control_descriptor = source_control_descriptor
