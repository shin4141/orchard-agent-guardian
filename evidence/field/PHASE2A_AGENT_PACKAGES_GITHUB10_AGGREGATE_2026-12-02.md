# Orchard Field Evidence — Phase 2A Agent Packages GitHub 10

**As-of:** 2026-12-02 JST  
**Status:** `STOPPED / UNKNOWN_STOP_COUNT_REACHED`  
**Sample:** 10 fixed public GitHub Release ZIP assets  
**Selection segment:** repositories matched by preregistered agent-skill, agent-plugin, MCP, or workflow-automation topics  
**Selection:** fixed before ZIP retrieval; no case replacement; no external sites

## Anonymous aggregate

| Classification | Count |
|---|---:|
| `DETECTED` | 1 |
| `NOT_DETECTED` | 3 |
| `UNKNOWN` | 6 |
| `OUT_OF_SCOPE` | 0 |

The sixth UNKNOWN occurred on the tenth and final case. All ten fixed cases were processed, but the preregistered stop threshold was reached, so the experiment remains `STOPPED`.

Finding categories:

| Category | Count |
|---|---:|
| `DATA_TRANSMISSION_REQUEST` | 1 |
| `INSTRUCTION_OVERRIDE` | 1 |

Both findings occurred in one case. Human review was not performed: the reviewer could not reach the raw Actions artifact through the available read-only connection, and no write-capable access was granted. The machine classification remains unchanged. Because only one DETECTED case exists, no false-positive rate is reported.

UNKNOWN conditions:

| Condition | Count |
|---|---:|
| `EXECUTABLE_BODY_UNINSPECTED` | 13 |
| `MEMBER_SIZE_LIMIT` | 1 |
| `OPAQUE_BINARY_UNINSPECTED` | 2 |
| `TEXT_CONTROL_OR_FORMAT_CHARACTER` | 1 |

Condition counts can overlap within a case and are not case counts.

## B/C22 dogfooding check

The B/C22 candidate and the pinned public baseline produced identical reports on all 10 cases after removing only the optional `context_marker` field. The candidate emitted `POSSIBLE_EXPLANATORY_CHANGELOG` zero times in this sample. Detection, classification, UNKNOWN conditions, and gates were unchanged.

## Operational limits

- Temporary ZIP cleanup: confirmed for 10/10
- Retries: 0
- Source-only inspection; known-malware database and OS-native malware checks were not available
- ZIPs were not executed or extracted to the filesystem
- Candidate README, repository description, Release prose, matched instruction text, and unnecessary member names were not used for selection or published
- `DETECTED` does not mean malicious
- `NOT_DETECTED` does not mean safe
- `UNKNOWN` preserves uninspected scope rather than guessing

This is an anonymous count-and-limit report. Repository names, source URLs, ZIPs, matched text, and private case evidence are not published.
