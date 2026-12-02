# Data sources and provenance

## Original answer dataset

The source is [Microhx/krillion-answers](https://github.com/Microhx/krillion-answers), an independent archive derived from the public reveal data of [Krillion](https://krillion.io/). This project is not affiliated with the game or the archive's maintainers.

The export used here is pinned to commit [`a944f7ee7e3888d372d25c1eeb592d3b1eebf5ff`](https://github.com/Microhx/krillion-answers/tree/a944f7ee7e3888d372d25c1eeb592d3b1eebf5ff), committed on December 1, 2026. Its [manifest](https://github.com/Microhx/krillion-answers/blob/a944f7ee7e3888d372d25c1eeb592d3b1eebf5ff/data/manifest.json) records an export time of `2026-12-01T08:53:52.343Z`.

The original compressed JSONL can be downloaded from this [immutable source URL](https://raw.githubusercontent.com/Microhx/krillion-answers/a944f7ee7e3888d372d25c1eeb592d3b1eebf5ff/data/krillion-answers.jsonl.gz). The full export is not duplicated in this repository.

- Upstream compressed JSONL: **22,078,051 bytes**.
- Upstream compressed SHA-256: `7c472dc91eabda6823657350b8057e84557f076f4463d5c2b2b7c4652a36bf63`.
- Upstream export: **2,767,850 rows**, including **15,973 popularity-derived rows**.
- Retained local source: only records with `source == "official"`, preserving their original JSONL bytes and order.
- Retained source: **2,751,877 rows**, **993 prompt occurrences**, **142 games/dates**, **674,936,552 bytes**.
- Retained source SHA-256: `9ae71de46997b48b8c1617f91b6a73e6254cdd63624c0cd5924df9a4f8b92557`.

Before publication, downloading that pinned compressed file and applying this filter reproduced the retained source's byte count and SHA-256 exactly. The [verification receipt](../provenance/upstream-verification.json) records this check. Filtering out popularity records also removes their seven prompt banks. No inferred popularity tiers are used in the bundled analysis.

The compact index then selects `tier == "deepcut"`: **2,604,513 answer rows** become **2,212,709 distinct normalized targets** and **2,597,971 target-to-prompt memberships**. It preserves all 993 prompt identities, including five with no Deep-cut answers. Original answer spellings and the other tiers can be recovered from the pinned upstream source; the compact target index stores normalized strings.

## What happened to the large generated archive?

The earlier approximately 23 GB `deepcut-all-v2` output was generated locally from the filtered source. It enumerated a restricted family of omitted-letter, adjacent-swap, and terminal-s guesses. It was not a separate upstream dataset or an exhaustive full-edit answer list.

That generated archive is deliberately excluded from this public repository. The compact index and coverage cache support the current full-edit analysis without needing those exported variants. The old archive's historical 70-prompt single-string and 205-prompt six-string results belong to its narrower generation model; they must not be confused with the current 154/357 results.

## Attribution and redistribution notice

The upstream [data notice](../provenance/upstream/DATA-NOTICE.md) is retained with the derived data. Prompt wording, answer lists, rarity tiers, and game content remain the property of their respective owners. The upstream [license](../provenance/upstream/LICENSE) covers its tooling and documentation; it does not license the game content itself. The archive excludes the publisher's authored quip descriptions.

The retained notice includes the local official-only filtering annotation. Its discussion of later popularity-derived data describes the upstream archive, not data included in this analysis.

## Correction-mechanism research

These references informed the investigation; the implemented model remains an explicit research assumption, not a recovered server specification:

- [Krillion's official FAQ](https://krillion.io/faq), including its explanation that aliases can be matched.
- [Parv Bhadra's correction investigation](https://parv.bearblog.dev/krillion/), which reports observations about normalization and typed-length allowances.
- [Krillion Dev Answers YOUR Questions](https://www.reddit.com/r/Krillion/comments/1wefalx/krillion_dev_answers_your_questions/), a community post whose author relays the developer's answers.

The public client and these reports do not establish every server-side matching detail. See [METHOD.md](METHOD.md) for the exact model used here.
