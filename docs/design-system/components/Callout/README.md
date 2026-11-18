# Callout

An in-context message in three levels (info, warning, critical) that says what is happening, why it matters and how to fix it, with the command when one exists.

- Full hairline `border` with a soft tint (`surface-2`, `status-warning-soft`, `status-critical-soft`) and `radius-lg`; never a colored left stripe.
- Title in `text-primary` 600; body in `text-secondary`, at most 72 characters per line.
- Full-page red banners are reserved for a failed production gate; everything else uses a Callout in place.
