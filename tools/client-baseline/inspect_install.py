#!/usr/bin/env python3
"""Read only known installation artifacts; never CLI config or login files.

Emits an allowlisted manifest, not binary contents. Does not execute either CLI.
Version stdout was independently checked in isolated namespaces by coordinator.
"""
import hashlib
import json
from pathlib import Path

CODEX_ROOT = Path('/usr/lib/node_modules/@openai/codex')
CODEX_NATIVE = CODEX_ROOT/'node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex'
CLAUDE_NATIVE = Path('/root/.local/share/claude/versions/2.1.325')


def artifact(path):
    data = path.read_bytes()
    return {'path':str(path), 'sha256':hashlib.sha256(data).hexdigest(), 'bytes':len(data)}


def inspect():
    try:
        package = json.loads((CODEX_ROOT/'package.json').read_text())
        native_package = json.loads((CODEX_ROOT/'node_modules/@openai/codex-linux-x64/package.json').read_text())
    except (OSError, ValueError) as exc:
        raise RuntimeError('known Codex installation metadata unavailable or invalid') from exc
    binary = CLAUDE_NATIVE.read_bytes()
    literals = []
    for value in ('2.1.325', '0.128.0', '59cf53e54c78', 'bun/1.4.4 npm/? node/v26.12.1 linux x64'):
        needle = value.encode()
        literals.append({'literal':value,'first_offset':binary.find(needle),'occurrences':binary.count(needle),
                         'evidence':'static-literal-presence; does not establish reachable behavior'})
    return {'schema_version':1,'evidence':'read-only-local-installed-artifact-inspection',
            'acquisition':'Already globally installed by user; no download, install, update, registry lookup or signature verification performed',
            'codex':{'version_stdout':'codex-cli 0.169.0','version_stdout_source':'coordinator isolated empty-config check; supplied global-cli.json',
                     'launcher':artifact(CODEX_ROOT/'bin/codex.js'),'native':artifact(CODEX_NATIVE),
                     'package':{'name':package['name'],'version':package['version'],'repository':package['repository'],
                                'optional_dependency':package['optionalDependencies']['@openai/codex-linux-x64'],
                                'native_package_version':native_package['version']},
                     'target':'x86_64-unknown-linux-musl (installation path; ELF static-pie, not glibc-linked native)',
                     'supply_chain_limit':'Local npm package metadata points at official OpenAI repository; installation history and registry integrity not independently verified'},
            'claude':{'version_stdout':'2.1.325 (Claude Code)','version_stdout_source':'coordinator isolated empty-config check; supplied global-cli.json',
                      'launcher_path':'/root/.local/bin/claude','native':artifact(CLAUDE_NATIVE),'embedded_literals':literals,
                      'target':'Linux x64 ELF dynamic /lib64/ld-linux-x86-64.so.2; host glibc 2.36',
                      'supply_chain_limit':'User-provided globally installed native CLI; original download URL/signature/install provenance not read or independently verified'},
            'not_evidence':['Static string occurrence does not prove a beta registry, condition, SDK call site, fingerprint algorithm, or default route',
                            'Node launcher runtime is not the Codex request runtime',
                            'Bun native implementation may advertise node in HTTP headers; preserve observed header rather than infer it from ELF']}


if __name__ == '__main__':
    print(json.dumps(inspect(),indent=2))
