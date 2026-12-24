#!/usr/bin/env python3
"""Mutation check: disable one security control at a time and require a test to fail.

A surviving mutant means the control has no regression test. Every source file
is restored after each run, including when the test command fails.
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MUTANTS = [
    (
        "src/response.rs",
        "if !RESPONSE_ENCRYPTION_ALG_VALUES_SUPPORTED.contains(&header.alg.as_str()) {",
        "if false {",
        ["-p", "siros-issuer-core", "--test", "response_gates", "a_non_ecdh_es_alg_refuses"],
        "JWE algorithm allow-list",
    ),
    (
        "src/response.rs",
        "if epk.d.is_some() {",
        "if false {",
        ["-p", "siros-issuer-core", "--test", "response_gates", "an_epk_with_private_material_refuses"],
        "ephemeral public-key hygiene",
    ),
    (
        "src/response.rs",
        "if recipient.d.is_some() {",
        "if false {",
        ["-p", "siros-issuer-core", "--test", "response_algorithms", "recipient_private_material_refuses_in_both_modes"],
        "recipient public-key hygiene",
    ),
    (
        "src/response.rs",
        "if !parts[1].is_empty() {",
        "if false {",
        ["-p", "siros-issuer-core", "--test", "response_algorithms", "a_direct_message_with_an_encrypted_key_refuses"],
        "direct encrypted-key shape",
    ),
    (
        "src/catalog.rs",
        "if let Some(other) = identifiers.insert(credential.identifier.as_str(), owner) {",
        "if let Some(other) = None::<&str> {",
        ["-p", "siros-issuer-core", "--test", "catalog_collisions", "duplicate_identifiers_refuse_at_load"],
        "duplicate catalog identifier refusal",
    ),
    (
        "service/src/config.rs",
        "if has_mirrors && self.catalog.serve.is_empty() {",
        "if false {",
        ["-p", "siros-issuer-service", "--test", "catalog_serve_required"],
        "required supported-VCT selection",
    ),
    (
        "service/src/store.rs",
        "let expired_now = record.expires_at_unix <= now",
        "let expired_now = false && record.expires_at_unix <= now",
        ["-p", "siros-issuer-service", "--test", "issuance_e2e", "retention_sweeper_expires_purges_and_hard_deletes"],
        "session expiry enforcement",
    ),
]


def main() -> int:
    baseline = subprocess.run(
        ["cargo", "test", "--locked", "--workspace", "--no-run"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if baseline.returncode != 0:
        print("ERROR: the unmodified workspace does not compile", file=sys.stderr)
        return 2

    survivors = []
    infrastructure = []
    for relative, old, new, test_args, label in MUTANTS:
        path = ROOT / relative
        original = path.read_text()
        if original.count(old) != 1:
            print(f"ERROR: {label}: expected one mutation site in {relative}", file=sys.stderr)
            return 2
        try:
            path.write_text(original.replace(old, new))
            result = subprocess.run(
                ["cargo", "test", "--locked", *test_args],
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
            )
        finally:
            path.write_text(original)
        if result.returncode == 0:
            survivors.append(label)
            print(f"SURVIVED: {label}")
        elif "FAILED" not in result.stdout:
            infrastructure.append(label)
            print(f"INFRASTRUCTURE ERROR: {label}\n{result.stdout}", file=sys.stderr)
        else:
            print(f"killed: {label}")
    if infrastructure:
        print(f"\n{len(infrastructure)} mutant(s) could not run", file=sys.stderr)
        return 2
    if survivors:
        print(f"\n{len(survivors)} surviving mutant(s)", file=sys.stderr)
        return 1
    print(f"all {len(MUTANTS)} mutants killed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
