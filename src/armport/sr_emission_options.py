"""The options that govern the bytes and structure of an SR emission."""

from dataclasses import asdict, dataclass, replace

from .errors import InputError
from .io import stable_digest
from .sr_guest_flags import BOUNDARIES
from .sr_guest_optimizations import OPTIMIZATIONS, OPTION_PROPERTIES
from .sr_range_optimizer import require_range_optimizer_version


@dataclass(frozen=True)
class EmissionOptions:
    assemble: bool = True
    diagnostic_map: bool = False
    range_optimizer_version: str | None = None
    range_optimizer_size_gate_required: bool = True
    # Historical artifact field. Region-v2 always recorded it as a no-op.
    fp_status_batching: bool = False
    engine_lowering_version: str | None = None
    fp_status_liveness: str = "eager"
    vfp_alignment: str = "strict"
    guest_optimizations: tuple[str, ...] = ()
    guest_flag_boundary: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "guest_optimizations", tuple(sorted(set(self.guest_optimizations)))
        )

    def validate(self) -> None:
        lowering = self.engine_lowering_version
        if lowering not in {None, "region-v2"}:
            raise InputError("SR_ENGINE_LOWERING: new emissions require region-v2 or the baseline")
        if self.range_optimizer_version is not None:
            require_range_optimizer_version(self.range_optimizer_version)
        if self.vfp_alignment not in {"strict", "host"}:
            raise InputError("SR_VFP_ALIGNMENT: unsupported policy")
        if self.fp_status_liveness not in {"eager", "auto"}:
            raise InputError("SR_FP_LIVENESS: unsupported policy")
        if self.fp_status_batching and lowering is None:
            raise InputError("SR_ENGINE_LOWERING: legacy FP status batching is retired")
        rewrites = set(self.guest_optimizations)
        if not rewrites <= OPTIMIZATIONS:
            raise InputError("SR_GUEST_OPT: unknown source-fact rewrite")
        for name in sorted(rewrites):
            missing = OPTION_PROPERTIES[name].requires - rewrites
            if missing:
                raise InputError(f"SR_GUEST_OPT: {name} needs " + ", ".join(sorted(missing)))
        if ("flag-liveness" in rewrites) != (self.guest_flag_boundary is not None):
            raise InputError(
                "SR_GUEST_OPT: flag-liveness and a declared flag boundary go together"
            )
        for name in ("fpscr-flag-liveness", "register-liveness"):
            # Both combine with the APSR facts (dead flags across a compare,
            # dead NZCV after a call) and use the same AAPCS boundary.
            if name in rewrites and self.guest_flag_boundary != "aapcs":
                raise InputError(f"SR_GUEST_OPT: {name} needs AAPCS flag-liveness")
        if (
            self.guest_flag_boundary is not None
            and self.guest_flag_boundary not in BOUNDARIES
        ):
            raise InputError(
                "SR_GUEST_OPT: flag boundary must be " + " or ".join(sorted(BOUNDARIES))
            )
        if rewrites and lowering != "region-v2":
            raise InputError(
                "SR_GUEST_OPT: source-fact rewrites require region-v2 lowering"
            )
        if "fp-status-unobserved" in rewrites and self.fp_status_liveness != "auto":
            raise InputError(
                "SR_GUEST_OPT: unobserved FP status needs the library reader proof"
            )

    def contract_digest(self) -> str:
        """Bind policy at the emission boundary, independent of worker count."""
        return stable_digest({"contract": "sr-emission-options-v1", **asdict(self)})

    def matches_summary(self, summary) -> bool:
        policy = self
        if self.engine_lowering_version is None and "fp_status_batching" not in summary:
            policy = replace(self, fp_status_batching=False)
        return summary.get("emission_options_digest") == policy.contract_digest()

    @classmethod
    def for_qualification(cls, config, library, *, engine_lowering=None, new_emission=False):
        scope = config.get("guest_optimization_libraries")
        rewrites = scope is None or library in scope
        # Build the recorded policy for artifact readers. The emission
        # entry point validates which policies can construct a fresh image.
        lowering = engine_lowering or config.get("engine_lowering")
        return cls(
            range_optimizer_version="v2",
            range_optimizer_size_gate_required=library
            in config.get("size_gate_libraries", ()),
            fp_status_batching=not new_emission or lowering == "region-v2",
            engine_lowering_version=lowering,
            fp_status_liveness=config.get("fp_status_liveness", "eager"),
            vfp_alignment=config.get("vfp_alignment", "strict"),
            guest_optimizations=config.get("guest_optimizations", ())
            if rewrites
            else (),
            guest_flag_boundary=config.get("guest_flag_boundary") if rewrites else None,
        )
