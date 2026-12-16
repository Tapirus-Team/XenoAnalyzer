#!/usr/bin/env python3
"""JSON bridge to tvm-recover.

Runs *inside* the tvm venv (Python 3.13) with ``engine/`` on PYTHONPATH and as
the working directory, so ``core.*`` imports resolve. Standard output carries
exactly one JSON object; anything the recovery prints is redirected to stderr.

    python tvm_bridge.py scan   <module>
    python tvm_bridge.py devirt <module> --out DIR [--root 0x...] [--steps N] [--blocks N]
    python tvm_bridge.py info   <module>

This file must stay free of project imports: it is executed by another
interpreter with a different sys.path.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import sys
from pathlib import Path


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_image(module: str | Path):
    from core.peimg import PeImage

    return PeImage(str(module))


def hexs(value: int) -> str:
    return f"0x{int(value):x}"


def sections_of(image) -> list[dict]:
    return [
        {
            "name": section.name,
            "va": hexs(section.va),
            "vsize": section.vsize,
            "raw_size": section.rsize,
            "executable": section.executable,
        }
        for section in image.sections
    ]


def scan(module: str) -> dict:
    image = load_image(module)
    vm = image.section_by_name(".tvm0")
    roots: list[int] = []
    if vm is not None:
        from core.devirt import module_roots

        with contextlib.redirect_stdout(sys.stderr):
            roots = list(module_roots(image))
    return {
        "ok": True,
        "module": str(module),
        "arch": "pe32+" if image.is64 else "pe32",
        "image_base": hexs(image.image_base),
        "entry": hexs(image.entry_point),
        "tvm0": None if vm is None else {"va": hexs(vm.va), "size": vm.vsize},
        "roots": [hexs(root) for root in roots],
        "sections": sections_of(image),
        "sha256": sha256_file(module),
    }


def info(module: str) -> dict:
    image = load_image(module)
    imports = {}
    try:
        imports = getattr(image, "imports", {}) or {}
    except Exception as exc:  # noqa: BLE001 - import table is optional context
        print(f"imports unavailable: {exc}", file=sys.stderr)
    return {
        "ok": True,
        "module": str(module),
        "arch": "pe32+" if image.is64 else "pe32",
        "image_base": hexs(image.image_base),
        "entry": hexs(image.entry_point),
        "sections": sections_of(image),
        "import_modules": len(imports),
        "sha256": sha256_file(module),
    }


def devirt(module: str, out_dir: str, root: int | None, steps: int | None, blocks: int | None) -> dict:
    image = load_image(module)
    vm = image.section_by_name(".tvm0")
    if vm is None:
        return {"ok": False, "error": "no .tvm0 section in the module"}
    from core.devirt import devirtualize, module_roots

    with contextlib.redirect_stdout(sys.stderr):
        roots = [root] if root is not None else list(module_roots(image))
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    results = []
    total_lines = 0
    total_effects = 0
    for current in roots:
        kwargs: dict = {"path_sensitive": True, "proof_dispatch": True}
        if steps:
            kwargs["steps"] = int(steps)
        if blocks:
            kwargs["blocks"] = int(blocks)
        with contextlib.redirect_stdout(sys.stderr):
            fn = devirtualize(image, vm, current, **kwargs)
        text_path = out / f"{hexs(fn.root)}.txt"
        text_path.write_text(fn.text or "", encoding="utf-8")
        state_path = out / f"{hexs(fn.root)}.guest-state.json"
        state = None
        if getattr(fn, "guest_state", None) is not None:
            try:
                state = fn.guest_state.to_dict()
            except Exception as exc:  # noqa: BLE001 - keep the listing even without a state dump
                print(f"guest state unavailable for {hexs(fn.root)}: {exc}", file=sys.stderr)
        state_path.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        lines = int(getattr(fn, "lines", 0) or 0)
        effects = len(getattr(fn, "effects", []) or [])
        total_lines += lines
        total_effects += effects
        results.append(
            {
                "root": hexs(fn.root),
                "summary": fn.summary,
                "blocks": int(fn.blocks),
                "unresolved": int(fn.unresolved),
                "instructions": int(fn.instructions),
                "truncated": bool(fn.truncated),
                "calls": int(getattr(fn, "calls", 0) or 0),
                "lines": lines,
                "effects": effects,
                "frame": getattr(fn, "frame", "unknown"),
                "state_projection": (getattr(fn, "recovery", {}) or {}).get("state_projection"),
                "text_path": str(text_path),
                "state_path": str(state_path),
                "state_written": state is not None,
            }
        )
    return {
        "ok": True,
        "module": str(module),
        "tvm0": {"va": hexs(vm.va), "size": vm.vsize},
        "roots": results,
        "total_lines": total_lines,
        "total_effects": total_effects,
        "sha256": sha256_file(module),
    }


USAGE = (
    "usage: tvm_bridge.py scan <module> | devirt <module> --out DIR [--root 0x..] "
    "[--steps N] [--blocks N] | info <module>"
)


def parse_args(argv: list[str]) -> dict:
    args = {"command": argv[0], "module": None, "out": None, "root": None, "steps": None, "blocks": None}
    if argv[0] not in ("scan", "devirt", "info"):
        raise SystemExit(USAGE)
    positional = []
    index = 1
    while index < len(argv):
        item = argv[index]
        if item == "--out":
            index += 1
            args["out"] = argv[index]
        elif item == "--root":
            index += 1
            args["root"] = int(argv[index], 0)
        elif item == "--steps":
            index += 1
            args["steps"] = int(argv[index], 0)
        elif item == "--blocks":
            index += 1
            args["blocks"] = int(argv[index], 0)
        elif item.startswith("--"):
            raise SystemExit(f"unknown option {item}\n{USAGE}")
        else:
            positional.append(item)
        index += 1
    if len(positional) != 1:
        raise SystemExit(USAGE)
    args["module"] = positional[0]
    return args


def main(argv: list[str]) -> int:
    if not argv:
        print(USAGE, file=sys.stderr)
        return 2
    try:
        args = parse_args(argv)
        if args["command"] == "scan":
            payload = scan(args["module"])
        elif args["command"] == "info":
            payload = info(args["module"])
        else:
            if not args["out"]:
                raise SystemExit("devirt needs --out DIR")
            payload = devirt(args["module"], args["out"], args["root"], args["steps"], args["blocks"])
    except SystemExit as exc:
        if exc.code not in (0, None):
            print(str(exc.code), file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - the bridge reports failures as JSON
        payload = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        json.dump(payload, sys.stdout, ensure_ascii=False)
        sys.stdout.write("\n")
        sys.stdout.flush()
        return 1
    json.dump(payload, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")
    sys.stdout.flush()
    return 0 if payload.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
