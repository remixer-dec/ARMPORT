"""Input-bound reuse of complete function emission intermediates."""
import json
from pathlib import Path

from .errors import InputError
from .io import stable_digest
from .sr_decode import Decoded
from .sr_decode_records import decode_record, encode_record
from .sr_static_stage_cache import StaticStageCache, implementation_inputs
from .sr_work_cache import work_environment_identities


class FunctionEmissionCache:
    """Reuse source and map rows, and the flag facts consumed by the emitter."""

    def __init__(self, library, policy, root, *, status_cache=None):
        stage = "sr-function-emission"
        files = ("function.json",)
        parameters = {"library": library.name, "image_base": library.image_base,
                      "patchable_spans": [list(span) for span in library.patchable_spans],
                      "options": policy.contract_digest()}
        if status_cache is None:
            from .sr_fp_liveness import emission_analysis_inputs
            status_cache = StaticStageCache(
                stage=stage, parameters=parameters,
                inputs=emission_analysis_inputs(library),
                script=Path(__file__).with_name("sr_function.py"),
                files=files, summary=files[0], decision="PASS", cache_root=root,
            )
        self.stage = status_cache
        self.binding = {**status_cache.binding, "stage": stage,
                        "parameters": parameters, "files": list(files)}
        codec = Path(__file__).with_name("sr_decode_records.py")
        decoder_paths, _ = implementation_inputs(codec, codec.parent)
        decoder, = work_environment_identities(({**decoder_paths, "driver": codec},))
        self.decode_base = {
            "stage": "sr-prepared-decodes",
            "schema": 1,
            "decoder": decoder,
            "python": self.binding["python"],
            "machine": self.binding["machine"],
            "image_base": library.image_base,
        }

    def _binding(self, function):
        return {**self.binding, "owner": [function.ordinal, function.function_id]}

    def require_unchanged(self, phase):
        self.stage._require_unchanged_inputs(phase)

    def decode_binding(self, keys):
        # The decoder consumes only these arguments. Bind the ordered cohort
        # so edits to templates or unrelated packet data can reuse its decodes.
        return {**self.decode_base, "cohort": stable_digest(
            [(rva, isa, encoding.hex(), it_cond) for rva, isa, encoding, it_cond in keys])}

    def restore_decodes(self, binding, batch, keys):
        rows = self.stage.cache.load_prepared(binding)
        if rows is None:
            legacy_binding = {**self.binding, "analysis": "prepared-decodes-v1", "batch": batch}
            legacy = self.stage.cache.load_prepared(legacy_binding)
            if legacy is None:
                return None
        try:
            if rows is None:
                if not isinstance(legacy, list) or len(legacy) != len(keys):
                    raise ValueError("decode cohort differs")
                rows = []
                for row, (rva, isa, encoding, it_cond) in zip(legacy, keys, strict=True):
                    if not isinstance(row, list) or len(row) != 5 or row[:4] != [
                            rva, isa, encoding.hex(), it_cond]:
                        raise ValueError("decode source PC differs")
                    rows.append(row[4])
            results = []
            if not isinstance(rows, list) or len(rows) != len(keys):
                raise ValueError("decode cohort differs")
            for row, (rva, isa, encoding, _) in zip(rows, keys, strict=True):
                decoded = decode_record(row)
                if not isinstance(decoded, str) and (
                        not isinstance(decoded, Decoded) or decoded.isa != isa
                        or decoded.address != (self.decode_base["image_base"] + rva) & 0xffffffff
                        or decoded.size != len(encoding)):
                    raise ValueError("decode address or ISA differs")
                results.append(decoded)
        except (KeyError, TypeError, ValueError, RecursionError) as failure:
            raise InputError("SR_EMIT_CACHE: invalid prepared decodes; bytes preserved") from failure
        return results

    def publish_decodes(self, binding, records):
        self.require_unchanged("prepared decode cache publication")
        return self._publish(binding, [encode_record(record) for record in records])

    def restore_flags(self, functions, analysis="guest-nzcv-v1", *, limit=15):
        binding = {**self.binding, "analysis": analysis}
        record = self.stage.cache.load_prepared(binding)
        if record is None:
            return None
        try:
            if set(record) != {"masks", "summary", "findings"}:
                raise ValueError("unexpected flag record fields")
            summary, findings, rows = record["summary"], record["findings"], record["masks"]
            if not isinstance(summary, dict) or not isinstance(findings, list):
                raise ValueError("invalid flag report")
            if not isinstance(rows, list) or len(rows) != len(functions):
                raise ValueError("flag owner coverage differs")
            masks = {}
            for (ordinal, live_in, live_out), function in zip(rows, functions, strict=True):
                pair = bytes.fromhex(live_in), bytes.fromhex(live_out)
                if (ordinal != function.ordinal
                        or any(len(values) != len(function.pcs)
                               or max(values, default=0) > limit for values in pair)):
                    raise ValueError("flag PC coverage or mask differs")
                masks[ordinal] = pair
        except (KeyError, TypeError, ValueError) as failure:
            raise InputError("SR_EMIT_CACHE: invalid flag analysis; bytes preserved") from failure
        self.require_unchanged("flag analysis cache lookup")
        return masks, summary, findings

    def publish_flags(self, functions, masks, summary, findings, analysis="guest-nzcv-v1"):
        self.require_unchanged("flag analysis cache publication")
        return self._publish({**self.binding, "analysis": analysis}, {
            "masks": [[function.ordinal, *(bytes(values).hex() for values in masks[function.ordinal])]
                      for function in functions],
            "summary": summary,
            "findings": findings,
        })

    def restore(self, function, symbol):
        record = self.stage.cache.load_prepared(self._binding(function))
        if record is None:
            return None
        if (not isinstance(record, dict)
                or set(record) != {"text", "records", "symbol", "counters", "engine_counts"}
                or record["symbol"] != symbol
                or not isinstance(record["text"], str) or not record["text"]
                or not isinstance(record["records"], list)
                or len(record["records"]) != len(function.pcs)
                or any(not isinstance(row, dict) or row.get("rva") != pc.rva
                       for row, pc in zip(record["records"], function.pcs, strict=True))
                or any(not isinstance(record[key], dict)
                       or any(type(value) is not int for value in record[key].values())
                       for key in ("counters", "engine_counts"))):
            raise InputError("SR_EMIT_CACHE: invalid function emission record; bytes preserved")
        return record

    def publish(self, function, item, records, source):
        record = {"text": source.read_text(), "records": records, "symbol": item.symbol,
                  "counters": dict(item.counters), "engine_counts": item.engine_counts}
        return self._publish(self._binding(function), record)

    def _publish(self, binding, record):
        result = self.stage.cache.store_prepared(binding, record)
        if (result == "exists"
                and self.stage.cache.load_prepared(binding) != json.loads(json.dumps(record))):
            raise InputError("SR_EMIT_CACHE: concurrent emission artifact differs; bytes preserved")
        return result
