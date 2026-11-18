# Button

Actions, with at most one primary button per view for the thing the view is for.

- Variants: `at-btn--primary` (`action-primary`), secondary (default, `surface-2` with `border`), `at-btn--danger` (`action-danger`, destructive and irreversible actions only), `at-btn--ghost` (text action in `link`).
- Labels are verbs in sentence case and keep their name through the flow: "Promote to regression" → toast "Promoted to regression".
- Height `control-height`; radius `radius-md`; focus is a 2px `focus-ring` outline offset 2px.
- The consumer provides the label, the click handler and, for destructive actions, a confirmation step.
