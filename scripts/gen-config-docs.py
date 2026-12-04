#!/usr/bin/env python3
"""Generate the configuration reference (docs/CONFIGURATION-REFERENCE.md)
from the Rust source's own doc comments.

The mechanism: the service's config structs (DeploymentConfig, the
backend's VpBackendConfig, the [wmp] block's WmpConfig) carry their
documentation as rustdoc `///` comments — the same place the code's
own review lives. This script reads the source, extracts each struct's
fields with their types, defaults (from serde attribute defaults),
serde attributes (defaults, deny_unknown_fields), and doc comments,
and emits a Markdown reference table.

    python3 scripts/gen-config-docs.py [--check]

`--check` compares the generated output against the committed
reference and exits non-zero on drift (the CI guard).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The config-bearing source files and the struct that roots each
# config section.
SOURCES = [
    ("service/src/config.rs", ["DeploymentConfig", "FlowStorageConfig", "ZkpDeploymentConfig", "ConfigClientRegistration", "PlatformSecretProvider"]),
    ("tunnelbana-plugin/src/lib.rs", ["VpBackendConfig", "ZkpBackendConfig"]),
]

# The WMP config's source of truth is the wmp-member crate (wallet-core);
# read it from the cargo checkout pinned in Cargo.lock.
def wmp_source():
    """The wmp-member crate's join.rs path, via cargo metadata."""
    import json
    import subprocess
    meta = subprocess.run(
        ["cargo", "metadata", "--format-version", "1"],
        capture_output=True, text=True, check=True,
        cwd=ROOT,
    ).stdout
    for pkg in json.loads(meta)["packages"]:
        if pkg["name"] == "wmp-member":
            return pkg["manifest_path"]
    return None


def load_wmp_structs():
    """Read the wmp-member crate's join.rs config structs. The cargo
    checkout exists after a build; when absent (a cold CI runner with no
    build artifacts), the generated reference still must match — the
    committed reference is the source of truth in that case, and the
    --check still guards the local structs."""
    manifest = wmp_source()
    if not manifest:
        return []
    path = Path(manifest).parent / "src" / "join.rs"
    if not path.exists():
        return []
    return [(str(path), ["WmpConfig", "WmpCredential", "WmpInvite", "WmpRelayTarget", "WmpGroupDeclaration"])]

STRUCT_RE = re.compile(r'pub struct (\w+) \{')
FIELD_RE = re.compile(
    r'pub (\w+):\s*([^,\n]+),'
)
DOC_RE = re.compile(r'^\s*///\s?(.*)$')
ATTR_RE = re.compile(r'#\[serde\(([^\]]*)\]')
TOML_NAME_RE = re.compile(r'serialize_with = "([^"]+)"')


def parse_struct_source(src: str, name: str):
    """Extract (fields, doc) for one struct from source text."""
    m = re.search(rf'pub struct {name}\s*(?::\s*[^{{]+)?\{{', src)
    if not m:
        return None, None, False
    start = m.end() - 1
    depth = 0
    for i in range(start, len(src)):
        if src[i] == '{':
            depth += 1
        elif src[i] == '}':
            depth -= 1
            if depth == 0:
                body = src[start + 1 : i]
                break
    # The doc comment above the struct
    struct_doc = []
    for line in src[: m.start()].splitlines()[-30:]:
        dm = DOC_RE.match(line)
        if dm:
            struct_doc.append(dm.group(1))
        elif line.strip() and not line.strip().startswith('#['):
            if struct_doc:
                break
    deny_unknown = 'deny_unknown_fields' in src[max(0, m.start()-200):m.start()]
    return body, struct_doc, deny_unknown


def parse_fields(body: str):
    """One entry per field: (name, type, doc, serde)."""
    fields = []
    lines = body.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        fm = re.match(r'\s*pub (\w+):\s*(.+?),\s*$', line)
        if fm:
            # Collect the doc lines above
            doc = []
            j = i - 1
            while j >= 0:
                dm = DOC_RE.match(lines[j])
                if dm:
                    doc.insert(0, dm.group(1))
                    j -= 1
                else:
                    break
            # Collect serde attrs above (docs AND attrs interleave above the field)
            serde = []
            j = i - 1
            while j >= 0 and not re.match(r'\s*pub ', lines[j]):
                am = ATTR_RE.search(lines[j])
                if am:
                    serde.append(am.group(1))
                j -= 1
            fields.append((fm.group(1), fm.group(2).strip(), ' '.join(doc), '; '.join(serde)))
        i += 1
    return fields


def toml_default(serde: str) -> str:
    """Extract the serde default from the attribute string."""
    if 'default' in serde:
        # default = "name" or #[serde(default)]
        m = re.search(r'default\s*=\s*"(\w+)"', serde)
        if m:
            return f'`{m.group(1)}()`'
        return 'field default'
    return ''


def generate() -> str:
    out = [
        '# Configuration reference',
        '',
        '<!-- GENERATED by scripts/gen-config-docs.py — do not edit by hand.',
        '     The source of truth is the Rust config structs\' doc comments. -->',
        '',
        'Every option, its type, its default, and its constraints — generated',
        'from the struct definitions in the Rust source. Strict sections',
        '(`deny_unknown_fields`) refuse unknown keys at parse time.',
        '',
    ]
    for path, structs in SOURCES + load_wmp_structs():
        src = Path(path).read_text()
        display = path if not path.startswith('/') else path[path.index('crates/'):]
        out.append(f'## `{display}`')
        out.append('')
        for name in structs:
            body, sdoc, deny = parse_struct_source(src, name)
            if body is None:
                continue
            out.append(f'### `{name}`')
            if deny:
                out.append('')
                out.append('*Strict: unknown fields refuse the parse.*')
            if sdoc:
                out.append('')
                out.append(' '.join(sdoc))
            out.append('')
            fields = parse_fields(body)
            if not fields:
                out.append('*(no public fields)*')
                out.append('')
                continue
            out.append('| Option | Type | Default | Notes |')
            out.append('|---|---|---|---|')
            for fname, ftype, fdoc, serde in fields:
                default = toml_default(serde)
                doc = fdoc if fdoc else ''
                out.append(f'| `{fname}` | `{ftype}` | {default} | {doc} |')
            out.append('')
    return '\n'.join(out)


def main():
    check = '--check' in sys.argv
    generated = generate()
    target = ROOT / 'docs' / 'CONFIGURATION-REFERENCE.md'
    if check:
        committed = target.read_text() if target.exists() else ''
        if committed != generated:
            print('The committed reference has drifted from the source.')
            print('Regenerate with: python3 scripts/gen-config-docs.py')
            sys.exit(1)
        print('The reference is current.')
        return
    target.write_text(generated)
    print(f'wrote {target}')


if __name__ == '__main__':
    main()
