# When the Inspector Goes Silent, the Gate Opens

### Measuring what Codex PreToolUse hooks do when the hook itself fails

## 1. A gate with two habits

Picture passport control at an airport. An officer checks each passport before the passenger can board.

The gate we measured had two habits:

- **If the officer could not decide within the time limit, the passenger walked through.**
- **If the officer said "no" but wrote no reason on the form, the passenger walked through.**

Meanwhile, the departure board showed only "inspection error". Anyone reading it would assume the passenger had been stopped. The passenger was already at the boarding gate.

We observed the same pattern with a Codex `PreToolUse` hook, the check that runs before a command executes. The time limit in our test was one second, and we chose that value ourselves.

## 2. This is documented, not a new hole

The Codex documentation already says that tool hooks are a useful guardrail, not a complete enforcement boundary. To block a call, a hook should exit with code 2 **and** write the reason to stderr, or return a JSON `deny` decision.

Others have reported the same behavior before us:

- openai/codex issue #41979 proposes an opt-in `failureMode` for `PreToolUse` hooks. The default would keep today's behavior, and `block` would stop the tool call on a timeout, crash, spawn failure or malformed output. Comments there report the same pass-through on codex-cli 0.152.1 and 0.153.3.
- The destructive_command_guard documentation reports that, on Codex 0.144.x for Windows, the legacy exit-2 path was classified as `PreToolUse Failed` and failed open, while a minimal JSON denial blocked correctly.

Our question was narrower: on a current CLI, exactly where is the line?

## 3. Setup

- macOS (arm64), `codex-cli 0.171.0-alpha.13.2`, 2026-12-02
- One trusted `PreToolUse` hook, matcher `^Bash$`, timeout set to 1 second
- The only command under test wrote a marker file inside a throwaway project
- Network closed except one loopback port for a local synthetic model response; writes limited to the throwaway directory
- Each condition measured once

## 4. Results

| Hook behavior | What the CLI showed | The command |
|---|---|---|
| Timed out (slept 4 s) | `PreToolUse Failed` | **ran** (marker file created) |
| Exit 2, no stderr reason | `PreToolUse Failed` | **ran** (marker file created) |
| Exit 2 with a stderr reason (control) | the reason | blocked |

The CLI did not show the hook's own failure reason or exit code. The word "Failed" reads like a block, but the command succeeded.

## 5. What hook authors can do today

1. **Always give a reason when you block.** In the CLI we measured, exit code 2 without a stderr reason did not act as a block. Use exit 2 with a stderr reason, or a JSON `deny`.
2. **At least in this configuration, design as if a timeout lets the call through.** The timeout is configurable (the default is 600 seconds for most hooks), but raising it does not remove timeout as a failure mode.
3. **Test the failure path, not only the healthy path.** Kill the hook, slow it down, make it return nothing, and check whether the command still runs.

## 6. The design question

As models get stronger, we hand them more complex work. The checks that guard that work also become more complex: more state to read, more evidence to compare. Developers can already raise the timeout. Raising it, though, does not remove timeout as a failure mode, and today the developer cannot choose what happens when it occurs.

> **The question is not how long a hook should wait. The question is who decides what happens when waiting fails.**

Codex already lets developers choose the time budget. Letting them choose the failure mode too, for example "block on timeout" only for high-loss operations such as external sends, secret reads or production writes, would fit the same design idea. Low-risk environments could keep today's fast, permissive default. That is the direction issue #41979 proposes.

## 7. Limits

- One CLI version, one configuration, one run per condition
- Local synthetic test with a harmless marker-file command
- No claim of exploitability or real-world damage
- No claim about other versions, platforms or agent products without separate measurement
- We do not know why the current default was chosen, and we do not guess

## 8. Reproduce it

The measurement script, hook fixtures, raw logs and SHA-256 sums are in `research/codex-hook-failopen-20261202/` ([files](./)).

```sh
python3 -I -B -S measure.py --output /private/tmp/codex-hook-recheck
cd evidence && /usr/bin/shasum -a 256 -c SHA256SUMS
```

— shin4141 (GitHub)
