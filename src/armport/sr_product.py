"""Product data supplied to the otherwise product-independent SR link pipeline.

The bundled profile is a compatibility adapter for legacy v1 artifacts, not
a library-name switch in the implementation. New configurations supply a
profile explicitly. No existing artifact or cache identity is migrated.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .errors import InputError
from .io import read_json

LEGACY_PROFILE = Path(__file__).resolve().parents[2] / "native/sr_module/products/mbexp.json"
_BASENAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*\.so$")
_TAG = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_GL_EXTENSION = re.compile(r"GL_[A-Za-z0-9_]+")
_GL_VENDOR = re.compile(r"[A-Za-z0-9_. -]+")
_HOST_LIBRARY = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*$")
GL_UPLOAD_SYMBOLS = ("glTexImage2D", "glCompressedTexImage2D", "glTexSubImage2D",
                     "glBufferData", "glBufferSubData")


# How the product treats the device. They reach only the runtime build and the
# package, so a linked product accepts new values (see with_device_settings).
DEVICE_SETTINGS = ("arm32_cpu_identity", "display", "egl_depth_bits", "game_text", "gl_depth_offset_bits", "gl_hidden_extensions",
                   "gl_hidden_vendors", "start_screen", "thread_booster", "unity_touch_drag")
# Those that only the package uses, so they do not need a new native build either.
PACKAGE_SETTINGS = ("display", "egl_depth_bits", "game_text", "start_screen", "thread_booster")
THREAD_BOOSTER = "libthreadbooster.so"


def safe_library_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", name)


def mod_support(profile: Mapping[str, Any]) -> bool:
    """``"mod_support": false`` ships the libraries without the mod surface."""
    return profile.get("mod_support", True)


def image_guest_code(profile: Mapping[str, Any], image: Mapping[str, Any]) -> str:
    """What the library embeds of ``image`` (see sr_image_sparse). Literal
    patches from mods need the complete image."""
    return image.get("guest_code", "embed" if mod_support(profile) else "omit_loader")


def exports_translated_entries(profile: Mapping[str, Any], name: str) -> bool:
    """Whether ``name`` exports its ``sr_f_*`` entries dynamically.

    Mods bind translated entries by name. Without mod support only libraries
    that another product library links against export them, unless the
    others only load after it (``order_only``, the compiled C#).
    """
    if mod_support(profile):
        return True
    if any(item["name"] == name and item.get("order_only") for item in profile["libraries"]):
        return False
    return any(name in item["dependencies"] for item in profile["libraries"])


def _start_screen_error(screen: Any, images: set[str]) -> str | None:
    """Why ``screen`` is not a start screen, or None.

    ``text`` names the game's own start text buffer; ``choices`` are lists of
    options, first one the default, which set ``android.os.Build`` fields
    (``build``, unless the device value is in ``build_unless``) or add text.
    """
    if not isinstance(screen, dict) or set(screen) - {"text", "choices"}:
        return "start_screen fields"
    buffer, choices = screen.get("text"), screen.get("choices")
    if buffer is not None and (not isinstance(buffer, dict) or set(buffer) != {"image", "symbol", "char_bytes"}
                               or buffer["image"] not in images or not isinstance(buffer["symbol"], str)
                               or buffer["char_bytes"] not in (1, 2, 4)):
        return "start_screen text buffer"
    if not isinstance(choices, list) or not choices:
        return "start_screen needs choices"
    for choice in choices:
        options = choice.get("options") if isinstance(choice, dict) else None
        if not isinstance(options, list) or not options or not all(isinstance(v, dict) for v in options):
            return "start_screen options"
        for names in ([v.get("name") for v in choices if isinstance(v, dict)], [v.get("name") for v in options]):
            if any(not isinstance(v, str) or not v for v in names) or len(set(names)) != len(names):
                return "start_screen names"
        for option in options:
            build, unless = option.get("build", {}), option.get("build_unless", {})
            if (set(option) - {"name", "text", "build", "build_unless"}
                    or not isinstance(build, dict) or not isinstance(unless, dict) or set(unless) - set(build)
                    or any(not re.fullmatch(r"[A-Z_]+", k) or not isinstance(v, str) for k, v in build.items())
                    or any(not isinstance(v, list) or not all(isinstance(x, str) for x in v) for v in unless.values())):
                return "start_screen build fields"
            text = option.get("text", "")
            if not isinstance(text, str) or not re.fullmatch(r"[ -~]*", text) or (text and buffer is None):
                return "start_screen option text"
    return None


def _display_error(display: Any) -> str | None:
    """Why ``display`` is not a display setting, or None.

    ``immersive`` fills the whole screen, cutout included. ``refresh_rate`` is
    "choose" (the start popup lists what the screen supports), or a rate to
    lock: "highest" or a number, for which the closest supported one is used.
    With a chosen or locked rate, a Unity game's own frame limit is off.
    ``shape`` keeps the picture at the proportions older games were laid out for,
    with side bars on longer screens: "16:9", or "choose" to offer it in the popup.
    """
    if not isinstance(display, dict) or not display or set(display) - {"immersive", "refresh_rate", "shape"}:
        return "display fields"
    if display.get("immersive", True) is not True:
        return "display immersive must be true or absent"
    rate = display.get("refresh_rate", "choose")
    if rate not in ("choose", "highest") and (type(rate) is not int or not 24 <= rate <= 480):
        return "display refresh_rate must be choose, highest or 24 to 480"
    if display.get("shape", "choose") not in ("choose", "16:9"):
        return "display shape must be choose or 16:9"
    return None


def _is_game_text(text: Any) -> bool:
    """A unity_text.py CSV file, relative to the repository, and its columns that the start popup
    offers. ``player_prefs`` are the game's own settings that go with a translation."""

    if not isinstance(text, dict) or set(text) - {"player_prefs"} != {"file", "languages"}:
        return False
    languages, prefs = text["languages"], text.get("player_prefs", {})
    return (isinstance(text["file"], str) and bool(text["file"]) and isinstance(languages, list) and bool(languages)
            and all(isinstance(v, str) and v for v in languages) and len(set(languages)) == len(languages)
            and isinstance(prefs, dict) and all(type(v) is int for v in prefs.values()))


def start_options(profile: Mapping[str, Any]) -> tuple[dict[str, Any] | None, bool]:
    """What the packaged start code reads, or None without any, and whether it shows a popup."""

    choices = profile.get("start_screen", {}).get("choices", [])
    display = profile.get("display", {})
    if not choices and not display and "game_text" not in profile:
        return None, False
    popup = ("game_text" in profile or "choose" in (display.get("refresh_rate"), display.get("shape"))
             or any(len(choice["options"]) > 1 for choice in choices))
    return {"choices": choices, **({"display": display} if display else {})}, popup


def validate_product_profile(profile: Mapping[str, Any]) -> None:
    def fail(reason: str) -> None:
        raise InputError(f"SR_PRODUCT_PROFILE: {reason}")

    if not isinstance(profile, Mapping) or profile.get("schema") != "armport_sr_product_v1":
        fail("schema differs")
    libraries, images = profile.get("libraries"), profile.get("images")
    if not isinstance(libraries, list) or not libraries or not isinstance(images, list) or not images:
        fail("libraries and images must be nonempty lists")
    if not isinstance(profile.get("mod_support", True), bool):
        fail("mod_support must be a boolean")
    names: set[str] = set()
    tags: set[str] = set()
    safe_names: set[str] = set()
    for item in libraries:
        if not isinstance(item, dict):
            fail("invalid library record")
        name, tag = item.get("name"), item.get("tag")
        if not isinstance(name, str) or not _BASENAME.fullmatch(name):
            fail("invalid library basename")
        if not isinstance(tag, str) or not _TAG.fullmatch(tag):
            fail("invalid library tag")
        safe = safe_library_name(name)
        if name in names or tag in tags or safe in safe_names:
            fail("duplicate library, tag, or generated directory")
        names.add(name)
        tags.add(tag)
        safe_names.add(safe)
        for field in ("dependencies", "android_libraries"):
            values = item.get(field)
            if (not isinstance(values, list) or any(not isinstance(v, str) for v in values)
                    or len(set(values)) != len(values)):
                fail(f"invalid {field}")
        if any(not _HOST_LIBRARY.fullmatch(v) for v in item["android_libraries"]):
            fail("invalid Android dependency")
        if not isinstance(item.get("order_only", False), bool):
            fail("order_only must be true or false")
        legacy_map = item.get("legacy_version_script")
        if legacy_map is not None and (not isinstance(legacy_map, str) or not _HOST_LIBRARY.fullmatch(legacy_map)):
            fail("invalid legacy version script")
    for item in libraries:
        if any(dep not in names or dep == item["name"] for dep in item["dependencies"]):
            fail("unknown or self dependency")
    if (not isinstance(profile.get("runtime_owner"), str) or profile["runtime_owner"] not in names
            or not isinstance(profile.get("boundary_owner"), str) or profile["boundary_owner"] not in names):
        fail("unknown runtime or boundary owner")
    lookups = profile.get("lookup_owners")
    if (not isinstance(lookups, list) or any(not isinstance(v, str) or v not in names for v in lookups)
            or len(set(lookups)) != len(lookups)):
        fail("invalid lookup owners")
    if profile["runtime_owner"] in lookups:
        fail("runtime owner cannot also define lookup veneers")
    base = profile.get("boundary_base")
    if type(base) is not int or base < 0 or base >= 2**32:
        fail("invalid boundary base")
    image_names: set[str] = set()
    owners: set[str] = set()
    for item in images:
        if not isinstance(item, dict):
            fail("invalid image record")
        name, owner, base = item.get("name"), item.get("owner"), item.get("guest_base")
        if (not isinstance(name, str) or not _HOST_LIBRARY.fullmatch(name)
                or name in image_names or not isinstance(owner, str) or owner not in names
                or type(base) is not int or not 0 <= base < 2**32 or base % 65536):
            fail("invalid image ownership or layout")
        if item.get("guest_code", "embed") not in ("embed", "omit_loader"):
            fail("image guest_code must be embed or omit_loader until sparse code omission has an address-use proof")
        image_names.add(name)
        owners.add(owner)
    if owners != names:
        fail("each library must own an image")
    if len({v["guest_base"] for v in images}) != len(images):
        fail("duplicate image bases")
    gl = profile.get("gl_uploads", {})
    if not isinstance(gl, dict) or set(gl) - names:
        fail("invalid GL importer set")
    for values in gl.values():
        if (not isinstance(values, list) or any(not isinstance(v, str) or v not in GL_UPLOAD_SYMBOLS for v in values)
                or len(set(values)) != len(values)):
            fail("invalid GL upload scope")
    hidden = profile.get("gl_hidden_extensions", [])
    if (not isinstance(hidden, list) or any(not isinstance(v, str) or not _GL_EXTENSION.fullmatch(v) for v in hidden)
            or len(set(hidden)) != len(hidden)):
        fail("invalid hidden GL extensions")
    vendors = profile.get("gl_hidden_vendors", [])
    if (not isinstance(vendors, list) or any(not isinstance(v, str) or not _GL_VENDOR.fullmatch(v) for v in vendors)
            or len(set(vendors)) != len(vendors)):
        fail("invalid hidden GL vendors")
    if not isinstance(profile.get("arm32_cpu_identity", True), bool):
        fail("arm32_cpu_identity must be a boolean")
    if type(profile.get("egl_depth_bits", 24)) is not int or profile.get("egl_depth_bits", 24) not in (16, 24, 32):
        fail("egl_depth_bits must be 16, 24 or 32")
    if type(profile.get("gl_depth_offset_bits", 16)) is not int or profile.get("gl_depth_offset_bits", 16) not in (16, 24):
        fail("gl_depth_offset_bits must be 16 or 24")
    if "start_screen" in profile and (reason := _start_screen_error(profile["start_screen"], image_names)):
        fail(reason)
    if "display" in profile and (reason := _display_error(profile["display"])):
        fail(reason)
    if not isinstance(profile.get("thread_booster", False), bool):
        fail("thread_booster must be a boolean")
    # Fingers move things this many times as far as they move (sr_unity_drag.c).
    speed = profile.get("unity_touch_drag", 1)
    if type(speed) not in (int, float) or not 0 < speed <= 10:
        fail("unity_touch_drag must be a speed up to 10")
    if "game_text" in profile and not _is_game_text(profile["game_text"]):
        fail("game_text needs a file and languages")
    if THREAD_BOOSTER in names:
        fail(f"{THREAD_BOOSTER} is added by the package")
    product_link_order(profile)  # Cycles cannot become loader/linker ordering accidents.
    dependencies = {v["name"]: v["dependencies"] for v in libraries}
    for name in names:
        if name != profile["runtime_owner"] and profile["runtime_owner"] not in dependencies[name]:
            fail("each non-runtime library must directly link to the runtime owner")


def product_link_order(profile: Mapping[str, Any]) -> tuple[str, ...]:
    dependencies = {item["name"]: set(item["dependencies"]) for item in profile["libraries"]}
    result: list[str] = []
    while dependencies:
        ready = sorted(name for name, deps in dependencies.items() if not deps)
        if not ready:
            raise InputError("SR_PRODUCT_PROFILE: cyclic product dependencies")
        for name in ready:
            result.append(name)
            del dependencies[name]
        for deps in dependencies.values():
            deps.difference_update(ready)
    return tuple(result)


def load_product_profile(path: Path = LEGACY_PROFILE) -> dict[str, Any]:
    profile = read_json(path)
    validate_product_profile(profile)
    return profile


def bundled_product_libraries() -> tuple[str, ...]:
    return product_link_order(load_product_profile())


def product_image_ranges(profile: Mapping[str, Any]) -> dict[str, tuple[int, int]]:
    """Return the product's reserved guest intervals within the translator window."""
    from .sr_contract import get_sr_contract

    validate_product_profile(profile)
    region = next(item for item in get_sr_contract()["window"]["regions"]
                  if item["name"] == "guest_images")
    images = sorted(profile["images"], key=lambda item: item["guest_base"])
    limits = [image["guest_base"] for image in images[1:]] + [region["end"]]
    ranges = {}
    for image, limit in zip(images, limits, strict=True):
        base = image["guest_base"]
        if not region["start"] <= base < region["end"]:
            raise InputError("SR_PRODUCT_PROFILE: image base outside the SR guest-image region")
        end = image.get("reserved_end", limit)
        if type(end) is not int or end % 65536 or not base < end <= limit:
            raise InputError("SR_PRODUCT_PROFILE: invalid or overlapping image reservation")
        span = image.get("measured_span")
        if span is not None and (type(span) is not int or not 0 < span <= end - base):
            raise InputError("SR_PRODUCT_PROFILE: measured image span exceeds the reservation")
        ranges[image["name"]] = (base, end)
    if "sr_guest_support" in ranges:
        if "libsr_guest_support.so" in ranges:
            raise InputError("SR_PRODUCT_PROFILE: ambiguous support image alias")
        ranges["libsr_guest_support.so"] = ranges["sr_guest_support"]
    return ranges


def product_image_bases(profile: Mapping[str, Any]) -> dict[str, int]:
    return {name: base for name, (base, _) in product_image_ranges(profile).items()}


def profile_from_manifest(manifest: Mapping[str, Any], profile: Mapping[str, Any] | None = None) -> dict[str, Any]:
    if profile is not None and manifest.get("product") is not None and manifest["product"] != profile:
        raise InputError("SR_PRODUCT_PROFILE: override differs from immutable embedded profile")
    value = dict(profile) if profile is not None else manifest.get("product")
    if value is None:
        # Old immutable kits predate an embedded profile. Explicit overrides
        # are accepted; the bundled adapter preserves their original contract.
        if manifest.get("schema") != "armport_sr_c5_link_kit_v1":
            raise InputError("SR_PRODUCT_PROFILE: manifest has no product profile")
        value = load_product_profile()
    validate_product_profile(value)
    if set(manifest.get("libraries", ())) != {v["name"] for v in value["libraries"]}:
        raise InputError("SR_PRODUCT_PROFILE: manifest library set differs")
    return value


def with_device_settings(embedded: Mapping[str, Any], profile: Mapping[str, Any]) -> dict[str, Any]:
    """The linked product's profile with the device settings of ``profile``.

    Everything else shaped the link and must be equal.
    """
    validate_product_profile(profile)
    linked = [{key: value for key, value in item.items() if key not in DEVICE_SETTINGS}
              for item in (embedded, profile)]
    if linked[0] != linked[1]:
        differing = sorted(key for key in {*linked[0], *linked[1]} if linked[0].get(key) != linked[1].get(key))
        raise InputError("SR_PRODUCT_PROFILE: these settings need a new link: " + ", ".join(differing))
    return dict(profile)


# Linux link names for the Android host libraries a profile declares. The
# NDK subset and liblog come from the platform backend in the runtime owner
# (native/sr_platform/linux); unknown libraries fail closed.
LINUX_HOST_LIBRARIES = {"m": "m", "dl": "dl", "EGL": "EGL", "GLESv2": "GLESv2",
                        "z": "z", "log": None, "android": None}


def linux_host_libraries(android_libraries: list[str]) -> list[str]:
    unknown = sorted(set(android_libraries) - set(LINUX_HOST_LIBRARIES))
    if unknown:
        raise InputError(f"SR_PRODUCT_PROFILE: no Linux mapping for host libraries {unknown}")
    return [LINUX_HOST_LIBRARIES[name] for name in android_libraries
            if LINUX_HOST_LIBRARIES[name] is not None]


def render_device_settings(profile: Mapping[str, Any]) -> list[str]:
    """The device settings the native build scripts read."""
    return [f"sr_gl_hidden_extensions={','.join(profile.get('gl_hidden_extensions', ()))}",
            f"sr_gl_hidden_vendors={shlex.quote(','.join(profile.get('gl_hidden_vendors', ())))}",
            f"sr_gl_depth_offset_bits={profile.get('gl_depth_offset_bits', 0)}",
            f"sr_arm32_cpu_identity={int(profile.get('arm32_cpu_identity', True))}"]


def _render_product_config(profile: Mapping[str, Any], host_libraries, *,
                           legacy_layout: bool = False, start_text: tuple[int, int, int] | None = None,
                           frame_limit: tuple[int, int, int] | None = None, touch_drag: bool = False, game_text: bool = False) -> str:
    validate_product_profile(profile)
    records = {item["name"]: item for item in profile["libraries"]}
    lines = ["# Generated from the validated product profile.", "sr_build_product() {"]
    for name in product_link_order(profile):
        item = records[name]
        version_script = f"libraries/{safe_library_name(name)}/exports.map"
        if legacy_layout:
            version_script = item.get("legacy_version_script")
            if not version_script:
                raise InputError("SR_PRODUCT_PROFILE: legacy kit requires version-script paths")
        args = (name, item["tag"], safe_library_name(name),
                " ".join(item["dependencies"]),
                " ".join(f"-l{dep}" for dep in host_libraries(item["android_libraries"])),
                str(int(name == profile["runtime_owner"])),
                str(int(name in profile["lookup_owners"])),
                str(int(name == profile["boundary_owner"])), version_script)
        lines.append("    sr_link_owner " + " ".join(shlex.quote(v) for v in args))
    lines += ["}", f"sr_product_library_count={len(records)}",
              *render_device_settings(profile)]
    if start_text:
        address, size, char_bytes = start_text
        lines.append(f"sr_start_text='-DSR_START_TEXT_ADDRESS=0x{address:x}u -DSR_START_TEXT_SIZE={size}u "
                     f"-DSR_START_TEXT_CHAR={char_bytes}u'")
    engine = [f"-DSR_FRAME_LIMIT_{name}=0x{value:x}u" for name, value in zip(("SLOT", "SETTER", "GETTER"), frame_limit or ())]
    if engine := engine + ["-DSR_TOUCH_DRAG"] * touch_drag + ["-DSR_GAME_TEXT"] * game_text:
        lines.append(f"sr_engine_functions='{' '.join(engine)}'")
    lines.append("")
    return "\n".join(lines)


def render_android_product_config(profile: Mapping[str, Any], *, legacy_layout: bool = False,
                                  start_text: tuple[int, int, int] | None = None,
                                  frame_limit: tuple[int, int, int] | None = None, touch_drag: bool = False, game_text: bool = False) -> str:
    """Emit a trusted shell input for NDK hosts without a Python interpreter.

    ``start_text`` is the start screen's (address, size, character bytes),
    ``frame_limit`` Unity's (slot, setter, getter), see ``unity_engine``.
    """

    return _render_product_config(profile, list, legacy_layout=legacy_layout, start_text=start_text,
                                  frame_limit=frame_limit, touch_drag=touch_drag, game_text=game_text)


def render_linux_product_config(profile: Mapping[str, Any]) -> str:
    """Emit build-linux.sh input: the same owner graph with Linux host libraries."""

    return _render_product_config(profile, linux_host_libraries)


def render_product_version_script(profile: Mapping[str, Any], name: str, *,
                                  native_exports: list[str] | None = None,
                                  m0_controls: bool = False) -> str:
    validate_product_profile(profile)
    exports = ["sr_f_*", "sr_c5_m0_*"] if exports_translated_entries(profile, name) else []
    if m0_controls and not exports:
        # The host load check looks its controls up by name; shipped links keep them local.
        exports.append("sr_c5_m0_*")
    if name == profile["runtime_owner"]:
        exports.append("sr_rt_*")
    if name == profile["runtime_owner"] or name in profile["lookup_owners"]:
        exports += ["sr_window_base", "sr_guest_base", "sr_guest_to_host", "sr_host_to_guest"]
    for symbol in sorted(set(native_exports or ())):
        if not _TAG.fullmatch(symbol):
            raise InputError("SR_PRODUCT_PROFILE: invalid native export symbol")
        exports.append(symbol)
    if not exports:
        return "SR_PRODUCT_1 {\n    local: *;\n};\n"
    return "SR_PRODUCT_1 {\n    global:\n" + "".join(f"        {v};\n" for v in exports) + "    local: *;\n};\n"
