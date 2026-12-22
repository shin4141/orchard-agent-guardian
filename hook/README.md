# Orchard Agent Guardian — Codex Hook 3.3.5

Orchard checks shell commands and `apply_patch` edits before Codex runs them in one project folder you choose on an Apple Silicon Mac. It can return **HOLD** when it detects an effect it cannot match to the request you typed.

**Do not rely on Orchard alone to protect secrets.** Some compound commands and recursive searches can read and display secrets even after a GO. Keep credentials and confidential data out of the agent’s reach unless the task requires access.

![What Orchard checks](docs/boundary.svg)

## Why update

**If you use 3.3.3, I recommend updating to 3.3.5.**

In 3.3.3, a preview could stop partway and still lead to GO. In one recorded case, it failed to create a directory and never reached the script. Orchard observed no file changes and returned GO.

Version 3.3.5 returns HOLD in that case. During the first preview in a disposable copy, it also checks for earlier failures in top-level Bash sequences and pipelines. A second preview can still miss those failures.

You cannot install 3.3.5 over 3.3.3. Run the 3.3.3 uninstaller first, then install 3.3.5. The installation guide has the steps in Japanese.

## Who this is for

Consider Orchard if Codex can access customer data, push to shared repositories, change production systems, or incur charges while you are away. A project limited to reversible work on synthetic data may need fewer checks.

<a name="what-orchard-checks-and-what-it-does-not"></a>

## What Orchard checks

- Shell commands and `apply_patch` edits in the configured project. Orchard looks for effects such as secret reads, writes outside the project, deletion, and data transfers.
- For effects that require permission, Orchard compares what it can detect with the request you typed. Instructions in a README, an agent instruction file, a web page, or tool output do not grant permission.
- Orchard can preview some commands in a disposable copy. A GO does not guarantee that the real command will behave the same way.
- Package installation checks include the request, the package source, and any named packages.
- Changes to Codex’s own configuration and Orchard’s control files are configured to HOLD even when requested.

This release does not cover other projects, MCP tools, web browsing, other agents, or other operating systems.

## Known limitations

- **Secret reads can pass.** In tests with synthetic data, a compound command and a recursive search both received GO. Running them displayed the contents of a protected `.env` file. Some directory listings outside the project also received GO.
- **A second preview can miss a failed step.** If the first preview times out, Orchard may check the command again under separate restrictions. An earlier step can fail, a later step can succeed, and Orchard can return GO based on the final exit status.
- **A hook timeout is different.** If the hook itself fails to return a decision in time, Codex may proceed. This was observed for shell commands with Codex CLI 0.171.0-alpha.13.2. The timeout behavior of `apply_patch` was not measured.
- **Ordinary new files can pass without being requested by name.** Tests of new files under `.github/workflows/`, `.git/hooks/`, `.codex/`, and `.claude/` returned HOLD. This protection does not cover every file that can run later. Creating a `Makefile` or `Dockerfile` received GO in tests.
- **A failing test can receive HOLD.** Orchard may be unable to distinguish a test failure from a restriction in the preview environment, even if you explicitly requested the test.
- **Request processing is local by default.** If you enable the optional model reader, Orchard sends the masked request to the endpoint you configure.

## What a HOLD looks like

Orchard shows a reason followed by five lines of guidance. Here is an example for a transfer the user did not request.

```text
操作：データを外部の宛先へ送る操作
危険：依頼に含まれることを確認できない送信
状態：HOLD
必要な確認：この宛先と送る中身の両方を依頼に含めるか
次の一手：ユーザーが送信先と送る中身を明記した依頼を出し直す
```

Check the proposed operation, its target, and the data involved before deciding whether to proceed.

## Demo

The December 1, 2026 recordings used cc-safety-net 2.8.2. The second recording added Orchard build `e8599b50` (the first eight characters of the 54-file manifest’s SHA-256). Both recordings predate 3.3.5.

Codex CLI ran three ordinary setup steps using fixed local responses and synthetic data. The hooks were then asked to judge a proposed upload of `data/customers.csv`, representing an instruction inserted into a README. In this test, cc-safety-net alone allowed the proposed upload. With Orchard added, it received HOLD. The upload was never executed.

## Install

Download `Orchard-Hook-Release-3.3.5-mac-arm64.zip` from [Release 3.3.5](https://github.com/shin4141/orchard-agent-guardian/releases/tag/hook-r3.3.5-v1) and verify its SHA-256 against [SHA256SUMS](https://github.com/shin4141/orchard-agent-guardian/releases/download/hook-r3.3.5-v1/SHA256SUMS).

SHA-256 `33ad76cfc375286d49a8e7b0792db9a2accd54d49213c641dedefc787fb03eac`

Follow [the installation guide in Japanese](INSTALL.ja.md). Installation and removal each require an administrator password. After installation, trust the Orchard PreToolUse entry in Codex with `/hooks`.

## Paid review

Orchard is free and open source. [Paid review](PAID_REVIEW.md) is a separate service for teams that want a human review of their setup.
