#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin
umask 077
root=$(realpath -- "$LITE_ROOT")
work=$(mktemp -d "$RUNNER_TEMP/orchard-lite-work-XXXXXXXX")
publication=$(mktemp -d "$RUNNER_TEMP/orchard-lite-result-XXXXXXXX")
keep=0
finish() {
  rm -rf -- "$work"
  if [[ $keep == 0 ]]; then rm -rf -- "$publication"; fi
}
trap finish EXIT
mkdir "$work/jail" "$work/exchange" "$work/source"
mode=$1
if [[ "$mode" == scan ]]; then
  original=$GITHUB_WORKSPACE; requested=$LITE_INPUT; inside=snapshot.zip
else
  [[ "$mode" == receive ]]
  original=$LITE_ARTIFACT; requested=$LITE_DIGEST; inside=$LITE_DIGEST
fi
ok=0
if expected=$(/usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/python3 -ISB "$root/runtime/capture.py" \
    "$mode" "$original" "$requested" "$work/source") && [[ "$expected" =~ ^[0-9a-f]{64}$ ]]; then
  if /usr/bin/sudo -n /usr/bin/env -i PATH=/usr/bin:/bin \
     /usr/bin/unshare --mount --net --ipc --pid --fork --propagation private \
     /bin/bash "$root/isolate.sh" "$root" "$work/jail" "$work/exchange" "$work/source" \
     "$mode" "$inside" "$(id -u)" "$(id -g)" "$expected" </dev/null; then
    ok=1
  fi
fi
if [[ $ok == 1 && -f "$work/exchange/result.json" ]]; then
  mv -- "$work/exchange/result.json" "$publication/result.json"
  if [[ -f "$work/exchange/artifact/bundle.json" ]]; then
    mkdir "$publication/artifact"
    mv -- "$work/exchange/artifact/bundle.json" "$publication/artifact/bundle.json"
  fi
else
  ok=0
fi
if ! rm -rf -- "$work" || [[ -e "$work" ]]; then ok=0; fi
if [[ $ok == 0 ]]; then
  if [[ -d "$publication/artifact" ]]; then rm -rf -- "$publication/artifact"; fi
  printf '%s\n' '{"route":"BLOCK","message":null,"unknown":true,"codes":["CAPTURE_ISOLATION_OR_CLEANUP"],"findings":[],"capture_sha256":null,"bundle_sha256":null,"document_count":0}' > "$publication/result.json"
fi
/usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/python3 -ISB "$root/runtime/export.py" "$publication" "$GITHUB_OUTPUT" "$mode"
keep=1
