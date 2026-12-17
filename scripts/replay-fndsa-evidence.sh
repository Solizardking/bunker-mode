#!/usr/bin/env bash
# Local-only evidence replay. No RPC, wallet, deployment, or network submission.
set -euo pipefail
if [ "$#" -ne 2 ]; then
  echo "usage: bash scripts/replay-fndsa-evidence.sh CLEAN_LEAN_SVM_CHECKOUT NEW_EVIDENCE_DIR" >&2
  exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
src="$(cd "$1" && pwd)"
mkdir "$2"
out="$(cd "$2" && pwd)"
expected_commit=f55fdf8459abdfc9fa30a6e44dd2fc4aeae5582c
expected_hash=8f1ed507b61d8862ef663387679813de9913bc1cf8d9dcf2a52db9e225ea6ad1
elf="$out/fndsa512_verify.so"
trap 'rc=$?; printf "%s\n" "$rc" > "$out/exit-status.txt"' EXIT
cd "$src"
test "$(git rev-parse HEAD)" = "$expected_commit"
test -z "$(git status --porcelain --untracked-files=normal)"
test "$(cat lean-toolchain)" = leanprover/lean4:v4.36.0
{
  git rev-parse HEAD
  cat lean-toolchain
  lake env lean --version
  git -C "$root" rev-parse HEAD
  rustc --version
  cargo-build-sbf --version
} | tee "$out/subjects.txt"
grep -q 'version 4\.36\.0' "$out/subjects.txt"
# LeanSVM.NttCorrect peaks near 8 GB RSS on its own. Built in parallel with
# the rest of a cold workspace, the job exceeds the 16 GB hosted runners and is
# killed (observed: runner shutdown, local exit 137). Build it alone first.
lake build LeanSVM.NttCorrect 2>&1 | tee "$out/lake-build-nttcorrect.log"
lake build 2>&1 | tee "$out/lake-build.log"
lake exe lean-svm build Examples.FnDsa512Verify Examples.FnDsa512Verify.entrypoint -o "$elf" --certify 2>&1 | tee "$out/compiler.log"
test "$(wc -c < "$elf" | tr -d '[:space:]')" = 10872
if command -v sha256sum >/dev/null; then
  actual_hash="$(sha256sum "$elf" | awk '{print $1}')"
else
  actual_hash="$(shasum -a 256 "$elf" | awk '{print $1}')"
fi
printf '%s  fndsa512_verify.so\n' "$actual_hash" | tee "$out/elf.sha256"
test "$actual_hash" = "$expected_hash"
cd "$root"
# The existing verified_* cases are ignored by ordinary CI; require their execution.
FNDSA_VERIFIER_SO="$elf" cargo test --release --locked -p bunker-vault --test litesvm verified_ -- --ignored --nocapture 2>&1 | tee "$out/litesvm.log"
grep -Eq 'test result: ok\. 8 passed; 0 failed; 0 ignored' "$out/litesvm.log"
printf '%s\n' 'LOCAL REPLAY ONLY; inspect compiler and test logs; no independent certification.' | tee "$out/result.txt"
