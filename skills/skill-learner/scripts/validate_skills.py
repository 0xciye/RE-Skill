#!/usr/bin/env python3
"""Validate self-contained RE-Skill/skills/ skill format, links, assets, and duplication."""

from __future__ import annotations

import py_compile
import re
import shutil
import sys
from collections import defaultdict
from pathlib import Path

REQ_HEADINGS = [
    "## Goal",
    "## When to use",
    "## Instructions",
    "## Examples",
    "## Constraints",
]
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
STOP_WORDS = {
    "and", "or", "the", "for", "to", "of", "in", "a", "an", "on", "by",
    "from", "use", "do", "not", "when", "route", "with", "is", "its",
    "as", "via", "only", "no", "into", "after", "then",
}
MAX_SOFT_LINES = 150
JACCARD_WARN = 0.25


def parse_frontmatter(lines: list[str], skill_name: str, errors: list[str]):
    if not lines or lines[0].strip() != "---":
        errors.append(f"{skill_name}: missing opening YAML '---'")
        return None
    try:
        end_fm = lines.index("---", 1)
    except ValueError:
        errors.append(f"{skill_name}: missing closing YAML '---'")
        return None
    fm_lines = lines[1:end_fm]
    if (
        len(fm_lines) != 2
        or not fm_lines[0].startswith("name: ")
        or not fm_lines[1].startswith("description: ")
    ):
        errors.append(f"{skill_name}: frontmatter must be single-line 'name' and 'description'")
        return None
    try:
        import yaml  # type: ignore

        data = yaml.safe_load("\n".join(fm_lines))
        if not isinstance(data, dict) or list(data.keys()) != ["name", "description"]:
            errors.append(f"{skill_name}: unexpected YAML frontmatter keys")
            return None
        name = str(data["name"]).strip()
        desc = str(data["description"]).strip()
    except ImportError:
        name = fm_lines[0][6:].strip().strip("\"'")
        desc = fm_lines[1][13:].strip().strip("\"'")
    if name != skill_name or not re.match(r"^[a-z0-9-]+$", name):
        errors.append(f"{skill_name}: invalid or mismatched frontmatter name {name!r}")
    if desc in (">-", "|", ">", "") or "\n" in desc:
        errors.append(f"{skill_name}: description must be a non-empty single line")
    return end_fm, name, desc


def check_links(
    md_path: Path,
    re_root: Path,
    extras: Path,
    errors: list[str],
    extras_refs: dict[str, set[str]],
    owner: str | None = None,
) -> int:
    txt = md_path.read_text(encoding="utf-8")
    cleaned = re.sub(r"```.*?```", "", txt, flags=re.S)
    cleaned = re.sub(r"`[^`\n]+`", "", cleaned)
    checked = 0
    for match in LINK_RE.finditer(cleaned):
        href = match.group(1).strip()
        if href.startswith(("http://", "https://", "#", "mailto:")):
            continue
        href_path = href.split("#", 1)[0]
        if not href_path:
            continue
        checked += 1
        if "_extras" in Path(href_path).parts:
            errors.append(f"STALE _extras LINK in {md_path.relative_to(re_root)}: {href}")
        resolved = (md_path.parent / href_path).resolve()
        if not resolved.exists():
            errors.append(f"BROKEN LINK in {md_path.relative_to(re_root)}: {href}")
        elif owner and extras.exists():
            try:
                rel = resolved.relative_to(extras.resolve())
                if rel.parts:
                    extras_refs[rel.parts[0]].add(owner)
            except ValueError:
                pass
    return checked


def content_tokens(text: str) -> set[str]:
    return {
        w
        for w in re.findall(r"[a-z0-9-]+", text.lower())
        if len(w) > 2 and w not in STOP_WORDS
    }


def main() -> int:
    dist = Path(__file__).resolve().parents[2]
    re_root = dist.parent
    extras = re_root / "_extras"

    errors: list[str] = []
    warnings: list[str] = []
    extras_refs: dict[str, set[str]] = defaultdict(set)
    descs: dict[str, str] = {}
    norm_lines: dict[str, set[str]] = defaultdict(set)
    total_links = 0

    skills = sorted(p for p in dist.iterdir() if p.is_dir())
    flat = sorted(p.name for p in dist.iterdir() if p.is_file())
    if flat:
        warnings.append(f"Unexpected top-level files in skills/: {flat}")
    if not (re_root / "CHANGELOG.md").exists():
        warnings.append("Missing CHANGELOG.md at RE-Skill root")

    for sdir in skills:
        sm = sdir / "SKILL.md"
        if not sm.exists():
            errors.append(f"{sdir.name}: missing SKILL.md")
            continue
        raw = sm.read_text(encoding="utf-8")
        lines = raw.splitlines()
        parsed = parse_frontmatter(lines, sdir.name, errors)
        if not parsed:
            continue
        end_fm, name, desc = parsed
        descs[name] = desc

        if len(lines) > MAX_SOFT_LINES:
            warnings.append(f"{name}: {len(lines)} lines exceeds soft cap ({MAX_SOFT_LINES}); consider offloading to references/")

        h1s = [i for i, line in enumerate(lines) if line.startswith("# ") and i > end_fm]
        if len(h1s) != 1:
            errors.append(f"{name}: expected 1 H1 title, found {len(h1s)}")

        positions = []
        for heading in REQ_HEADINGS:
            hits = [i for i, line in enumerate(lines) if line.strip() == heading]
            if len(hits) != 1:
                errors.append(f"{name}: heading {heading!r} count={len(hits)}")
            else:
                positions.append(hits[0])
        if positions != sorted(positions):
            errors.append(f"{name}: required headings out of order")

        if "authoriz" not in raw.lower():
            errors.append(f"{name}: missing authorization scope language")

        if "## Examples" in raw and "## Constraints" in raw:
            ex = raw.split("## Examples", 1)[1].split("## Constraints", 1)[0]
            if ex.count("**Input:**") < 2 or ex.count("**Output:**") < 2:
                warnings.append(f"{name}: fewer than 2 Input/Output examples")

        total_links += check_links(sm, re_root, extras, errors, extras_refs, owner=name)
        for line in lines[end_fm + 1 :]:
            stripped = line.strip()
            if len(stripped) >= 65 and not stripped.startswith("|---"):
                norm_lines[stripped].add(name)

    aux_mds = [
        p for p in dist.rglob("*.md")
        if p.name != "SKILL.md" and "assets" not in p.parts
    ]
    for root_md in re_root.glob("*.md"):
        aux_mds.append(root_md)
    for md in aux_mds:
        total_links += check_links(md, re_root, extras, errors, extras_refs)

    ref_corpora: dict[str, str] = {}
    for sdir in skills:
        sm = sdir / "SKILL.md"
        if not sm.exists():
            continue
        sm_txt = sm.read_text(encoding="utf-8")
        parts = [sm_txt]
        for ref_md in sorted(sdir.glob("references/*.md")):
            rel_ref = ref_md.relative_to(sdir).as_posix()
            if rel_ref in sm_txt:
                parts.append(ref_md.read_text(encoding="utf-8"))
        ref_corpora[sdir.name] = "\n".join(parts)

    for asset in sorted(dist.rglob("*")):
        if not asset.is_file() or asset.name in ("SKILL.md", "CHANGELOG.md") or "__pycache__" in asset.parts:
            continue
        skill_name = asset.relative_to(dist).parts[0]
        rel_in_skill = asset.relative_to(dist / skill_name).as_posix()
        corpus = ref_corpora.get(skill_name, "")
        segs = rel_in_skill.split("/")
        candidates = [rel_in_skill] + ["/".join(segs[:i]) + "/" for i in range(1, len(segs))]
        if not any(c in corpus for c in candidates):
            errors.append(f"UNREFERENCED local asset: {asset.relative_to(dist).as_posix()}")
        if asset.suffix == ".py":
            try:
                py_compile.compile(str(asset), doraise=True)
            except py_compile.PyCompileError as exc:
                errors.append(f"SYNTAX ERROR in {asset.relative_to(dist).as_posix()}: {exc}")

    for cache_dir in dist.rglob("__pycache__"):
        shutil.rmtree(cache_dir, ignore_errors=True)

    if extras.exists():
        for entry in sorted(extras.iterdir(), key=lambda p: p.name.lower()):
            if not extras_refs.get(entry.name):
                errors.append(f"ORPHANED _extras entry: {entry.name}")

    for text, owners in sorted(norm_lines.items()):
        if len(owners) > 1:
            errors.append(f"DUPLICATE LINE across {sorted(owners)}: {text[:80]}")

    names = sorted(descs)
    max_jac = (0.0, "", "")
    for i, a in enumerate(names):
        ta = content_tokens(descs[a])
        for b in names[i + 1 :]:
            tb = content_tokens(descs[b])
            jac = len(ta & tb) / len(ta | tb) if (ta | tb) else 0.0
            if jac > max_jac[0]:
                max_jac = (jac, a, b)
            if jac >= JACCARD_WARN:
                warnings.append(f"High description overlap ({jac:.2f}): {a} <-> {b}")

    print(
        f"skills={len(skills)} links_checked={total_links} "
        f"max_desc_jaccard={max_jac[0]:.3f} ({max_jac[1]}<->{max_jac[2]}) "
        f"warnings={len(warnings)} errors={len(errors)}"
    )
    for w in warnings:
        print(f"  WARN: {w}")
    for e in errors:
        print(f"  ERROR: {e}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
