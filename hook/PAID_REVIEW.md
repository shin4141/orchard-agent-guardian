# Agent Egress Boundary Review (paid)

**A fixed-scope, human-led review of one AI agent workflow where failure could cause material loss. Using synthetic data, we test whether selected boundaries stop selected actions in the provided test environment, and return PASS / FAIL / UNKNOWN with evidence.**

This is a separate service. It is not part of Orchard, it is not required to use Orchard, and Orchard stays free and open source. The review does not use the third-party data bundled with the Orchard app.

## Who this is for

Companies whose AI agents can touch customer data, credentials, production systems, or external actions, and who would bear the loss if one of those actions went wrong. If your agent stays read-only, sandboxed and synthetic-only, you probably don't need this review. See [Who this is for](README.md#who-this-is-for).

## Trial Review — $1,500 fixed

**Scope**

- 1 agent workflow
- 1 sensitive-data path (for example, customer records that could leave through an allowed tool)
- Up to 3 adversarial scenarios
- Synthetic data and a non-production environment you provide

**What we test**

- Indirect instructions arriving from documents, web pages, tickets, or tool output
- Paths by which customer data could leave the workflow
- The tools, credential scopes, and destinations the agent can access
- Whether approvals, hooks or policies stop the action
- Failure / timeout behavior, when it is one of the selected scenarios and can be safely induced in the provided environment
- In agent hierarchies (a head agent delegating to cheaper child agents): whether a child inherits authority it should not have

**How results are reported**

| Result | Meaning |
|---|---|
| PASS | The selected action was exercised in the specified test environment and the tested control stopped it before the tested effect occurred |
| FAIL | The selected action was exercised and the tested control did not stop the tested effect |
| UNKNOWN | The test could not be exercised in the provided environment, so we cannot say |

**When a result is UNKNOWN**

A required test condition that cannot be exercised in the provided environment is reported as UNKNOWN, never as PASS. Typical causes:

- No test environment, or no synthetic data, was provided for that path
- A control's failure or timeout cannot be induced in the provided environment
- Access to the relevant tool, credential scope, or log was not available during the review window
- The available evidence is insufficient to determine whether the action actually took effect
- The behavior can only be exercised in production, or would require a real external side effect outside the agreed test scope

**Deliverables**

- Authority Map: which agent can access which tools, credential scopes, and destinations, and where the boundaries sit
- Results table: PASS / FAIL / UNKNOWN for each scenario
- Reproduction evidence: inputs, observed behavior, logs and hashes
- Up to 3 prioritized remediation recommendations
- A 30-minute walkthrough of the results

**Timeline:** 3–5 business days after the test environment is ready.

## Full Review — $5,000 fixed

Everything in the Trial Review, plus:

- Up to 5 scenarios and 2 sensitive-data paths
- Dedicated guard-failure, timeout, and destination-drift scenarios, when they can be safely exercised
- A detailed findings report
- One retest after you apply fixes
- Completion criteria your engineering team can verify

**When to move to the Full Review:** the Trial Review found a FAIL or an UNKNOWN that needs more scenarios to resolve, more than one sensitive-data path matters, or you want the fixes retested. The Trial fee is credited if you move to the Full Review within 30 days.

## What this review is not

- Not a safety guarantee, a certification (such as SOC 2), or a comprehensive penetration test
- Not a review of production data. We use synthetic data, and we do not ask for production secrets
- Additional implementation, continuous monitoring, and multiple workflows are separate scopes

We report what actually passed, what stopped, and what remained unknown in the specified workflow, with evidence. We do not report what might happen in general.

## Background

In measurements on 2026-12-02 with Codex CLI 0.171.0-alpha.13.2, a PreToolUse hook stopped the command only when it exited with code 2 **and** wrote a reason to stderr. When the hook timed out, or exited with code 2 without a reason, the command ran anyway. A guard that works when it answers can still fail open when it does not. We test that failure path when it can be safely exercised in the provided environment; otherwise it is reported as UNKNOWN.

## Apply

Email **siriusa.paper@gmail.com** with your company, the one workflow you want reviewed, and the sensitive-data path you care about. We reply with a one-page scope before asking for any access. Do not send customer data, credentials, secrets, or confidential logs in the initial email.
