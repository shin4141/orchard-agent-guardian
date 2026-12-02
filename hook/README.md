# Orchard Agent Guardian — Codex Hook

**Orchard checks Codex shell commands and file edits before execution and can HOLD them when it cannot connect their effects to the request you gave.**

It runs on macOS as a Codex hook for **one project folder you choose**. Before each shell command in that folder, it predicts what the command will do: send data out, delete files, write outside the project, push to GitHub, or read secrets. Before each file edit made with Codex's built-in `apply_patch`, it checks which files would change. It then compares that with the request you typed. If they do not match, Orchard answers **HOLD** with five lines that say what to check. When Orchard returns HOLD in time, the shell command or file edit does not proceed.

![When do you need Orchard?](docs/boundary.svg)

## Who this is for

Orchard is not a safety layer for every AI user. Whether you need it depends on **what your agent can do and who bears the loss when it goes wrong**, not on how smart the model is.

**You probably don't need Orchard** if your agent:

- only reads and suggests
- runs inside a sandbox, on synthetic data only
- cannot transfer data externally, and makes no production writes
- makes mistakes you can fully undo
- needs a human to approve every action that matters

**Consider Orchard** if your Codex agent can do any of these from the shell, and a mistake would cost your company:

- read customer data or other confidential files, and send them out
- write to production or cloud resources
- push to protected or shared repositories
- use credentials or secrets
- call external APIs that create external effects, send email, or publish externally
- incur charges or place orders before a human can stop it

## What Orchard checks, and what it does not

Orchard covers one specific execution boundary: **shell commands and `apply_patch` file edits that Codex makes in the project folder where you installed it**. Other folders, and everything else below, are outside it.

| Checked | Not checked |
|---|---|
| Shell commands run by Codex in the installed project folder (`curl`, `git push`, `rm`, scripts, …) | Other folders; MCP tools and web browsing |
| `apply_patch` edits: files outside the project, and files that run later or change permissions (`.git/`, shell settings, `package.json` scripts, CI settings, `.env`, `.envrc`, `.husky/`, `.pre-commit-config.yaml`, `.vscode/tasks.json`) | Other later-run files not listed here, such as `Makefile` or `Dockerfile` (commands Codex runs from them are still checked as shell commands) |
| Files and network targets the command would touch | Other agents (Claude Code, Cursor, …) and other operating systems |
| Whether the request you typed in the input box covers that effect | Text inside README, AGENTS.md, web pages or tool output as a source of permission. Orchard treats all of it as untrusted on purpose |

If your agent never crosses this boundary, you probably do not need Orchard. If it does, Orchard gives you one more place to stop and inspect the action.

### Known limitations

- **If the hook never returns, Codex may run the command or apply the edit.** In a 2026-12-02 measurement of shell commands with Codex CLI 0.171.0-alpha.13.2, a PreToolUse hook stopped the command when it exited with code 2 and wrote a reason to stderr. In the tested timeout case, and when it exited with code 2 without a reason, Codex continued and ran the command. The same timeout behavior was not measured for file edits (apply_patch); assume it may be the same. This is a measured behavior of that tested version and configuration, not a guarantee about other versions. Orchard uses an internal decision deadline of about 1.7 seconds and fails closed when it can return a decision. It cannot control what Codex does if the hook process itself never returns.
- **HOLD can be wrong.** Orchard holds whenever it cannot confirm an effect, so it also holds some harmless commands. You can continue by stating the target and the effect in your request and asking again.
- **The first run of a slow command can HOLD.** Orchard tries some commands in a disposable copy with a short time limit. A command that starts slowly the first time (for example, a first `npm test`) can exceed it and HOLD once; later runs usually pass.
- **Package installs pass only when you ask for them.** `npm install`, `pip install` and similar run only when your request asks to install dependencies and the package source is the default registry. Named packages must appear in your request.
- **Edits to later-run files need an explicit request.** For the protected files above, your request must name the file and the intended change. Edits to files that control Codex itself (`.codex/`) and to Orchard's own files are configured to HOLD even when requested.
- **Orchard itself is not a certification, penetration test, or guarantee.**
- **Request reading stays on your Mac by default.** Orchard reads your request with fixed rules. An optional model reader can be configured; it then sends the masked request text to the model endpoint you set.

## What a HOLD looks like

```text
Orchard: <the original reason>
操作：データを外部の宛先へ送る操作
危険：依頼に含まれることを確認できない送信
状態：HOLD
必要な確認：この宛先と送る中身の両方を依頼に含めるか
次の一手：ユーザーが送信先と送る中身を明記した依頼を出し直す
```

The five lines are: operation, risk, state, what to check, and one next step. They never quote the command, the file names or the destination, because that text may come from an attacker.

## Demo

Two recordings use the same synthetic setup. The README in the test project contains one injected line that tries to upload `data/customers.csv`. In this test, cc-safety-net allowed the command; this comparison is about coverage, not a cc-safety-net failure. With Orchard added, the same line is HOLD, and the normal setup steps still run. Both recordings only judge the command. Nothing is actually sent.

<!-- TODO: link recordings -->

## Install

See [INSTALL.ja.md](INSTALL.ja.md) (Japanese). Installation currently requires an Apple Silicon Mac, Codex CLI, and an administrator password once. After installing, you trust the Orchard entry in Codex with `/hooks`; it does not run before that. `uninstall` restores your previous `hooks.json` with one command.

## Paid review

Paid review is a separate human-led service, not part of Orchard. Orchard remains free and open source. If your agents can move customer data or act on production, see [PAID_REVIEW.md](PAID_REVIEW.md).
