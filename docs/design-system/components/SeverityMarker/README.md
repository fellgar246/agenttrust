# SeverityMarker

The severity of a finding or violation, told by shape, color and name together so it reads in grayscale and for color-vision deficiency.

| Severity | Shape | Token | Sort |
|---|---|---|---|
| Critical | square | `status-critical` | 1 |
| High | diamond | `status-serious` | 2 |
| Medium | triangle | `status-warning` | 3 |
| Low | filled circle | `text-secondary` | 4 |
| Info | hollow circle | `text-muted` | 5 |

The name is always shown in ink. In summaries, pair it with a count and the change since the last run ("4 critical +4").
