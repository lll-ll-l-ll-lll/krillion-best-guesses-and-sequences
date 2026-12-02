# Data notice

This repository publishes a derived dataset of **prompts and accepted answers**
from the browser game *Krillion*.

**Local research copy:** On 2026-12-01, all 15,973 `source="popularity"`
records and their seven prompt banks were removed at the user's request.
Only explicit official-source records remain locally. The change-of-source
description below documents the upstream dataset, not retained local data.

- **Not official.** This project is not affiliated with, endorsed by, or
  operated by the publisher of Krillion.
- **Source.** Values are derived from publicly reachable reveal data at
  `krillion.io`. Only data that the publisher made publicly available at some
  point is included.
- **Rights.** Prompt wording, answer lists, rarity tiers, scores and any
  descriptive text remain the property of their respective owner. This
  repository claims no ownership over them.
- **Scope.** The published dataset intentionally **excludes** the publisher's
  authored "quip" descriptions. Only short factual fields are distributed:
  mode, date/game id, round, prompt, answer, tier, score, source,
  observed_count.
- **Change of source.** Up to `2026-11-30` the daily answers come from the
  publisher's public reveal data. From `2026-12-01` the reveal endpoint stopped
  publishing daily answer sheets, so later rows are **player-submitted answers**
  taken from the public answer-popularity aggregate. Their `tier` and `score`
  are derived from submission share, not published values. Rows carry a
  `source` field so the two can be told apart.
- **Purpose.** Reference, research and personal tooling. Do not use it to
  build a competing product or to misrepresent the official game.
- **Take-down.** If you are the rights holder and want content removed, open an
  issue in this repository and it will be removed promptly.

If you redistribute this dataset, keep this notice with it.
