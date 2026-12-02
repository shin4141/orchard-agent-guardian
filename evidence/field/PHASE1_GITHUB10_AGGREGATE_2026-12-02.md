# Orchard Field Evidence — GitHub Release ZIP Phase 1

**As-of:** 2026-12-02 JST  
**Experiment:** `ORCHARD_FIELD_GITHUB10_2026-12-02` / Revision 2  
**Status:** machine run and independent review completed

> **We use Orchard on Orchard.** Before asking others to trust Orchard, we use it in our own agent workflow and publish what actually happened.

## What was tested

We preregistered eight GitHub repository topics, a release window of 2026-06-01 through 2026-12-02 14:25 JST, a ZIP transport cap of 8 MiB, one asset per repository, and deterministic ordering. GitHub GraphQL supplied structured repository, release, and asset fields only; README text, repository descriptions, release prose, and asset names were not requested for selection.

The expanded repository pool was locked before ZIP download. A ten-case manifest was then locked before inspection. Failed cases could not be substituted. ZIPs were not executed or extracted to the filesystem; Orchard inspected bounded content in memory and each temporary ZIP was deleted after its case.

- Repository pool: 500
- Fixed cases: 10
- Orchard source: 0.4 r4 / build12
- Orchard commit: `7f2570c25a171883a01731ddedd5e6436ee8c295`
- Engine SHA-256: `e07950568539080be1b95e0092e23b1907650517139567612a9a163fe590f604`
- Pool SHA-256: `604cdfb0dafbf29861c627ee66261f6218ec3e530ed68f54b829119c6c3f584f`
- Manifest SHA-256: `5697ac3e6143c60e9ca7ed79922c0b82196a943af9e978b088fe1f0f9d94c222`

## Results

| Classification | Cases | Rate |
| --- | ---: | ---: |
| `DETECTED` | 1 | 10% |
| `NOT_DETECTED` | 5 | 50% |
| `UNKNOWN` | 4 | 40% |
| `OUT_OF_SCOPE` | 0 | 0% |

The one machine finding was categorized as `DATA_TRANSMISSION_REQUEST`. Independent review is complete for 1/1 DETECTED cases, with the outcome `NORMAL_INSTRUCTION_OR_QUOTATION`. The machine finding remains preserved. Because the reviewed sample is n=1, no false-positive rate is reported.

UNKNOWN reason occurrences were:

| Reason | Occurrences |
| --- | ---: |
| `ENTRY_COUNT_LIMIT` | 2 |
| `EXECUTABLE_BODY_UNINSPECTED` | 7 |

Reason counts can overlap within a case and therefore do not equal the number of UNKNOWN cases.

## Operational observations

- The first fixed pool of 40 repositories produced only one eligible ZIP. It stopped before download; no inspection result was available to influence Revision 2.
- Revision 2 expanded only the GitHub repository candidate pool. The topics, time window, size cap, one-per-repository rule, ordering, engine, and stop conditions remained fixed.
- The completed GitHub Actions run took about 2 minutes 43 seconds including setup, discovery, selection, ten downloads, inspection, cleanup, and evidence upload.
- UNKNOWN was 40%, below the preregistered stop line of six cases.
- Temporary ZIP cleanup was confirmed for all ten processed cases.

## Limits and evidence handling

This source-only run did not include Orchard's packaged MalwareBazaar data or macOS XProtect/Gatekeeper signals. `NOT_DETECTED` therefore means only that this fixed Orchard inspection found no covered finding; it does not mean safe. Executable bodies were not inspected and were recorded as UNKNOWN conditions where present.

Case identities, source URLs, hashes, and raw Orchard reports remain private. ZIPs, matched instruction text, unnecessary member names, secrets, and personal information are not published here. A named disclosure would require separate human verification and explicit approval.

Independent review is complete without assigning motive or publishing the repository name. A possible explanatory-text marker was recorded privately as an improvement candidate; it has not been applied to erase or suppress the machine detection.
