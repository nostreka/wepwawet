# Operator cockpit design prototype

This directory preserves the accepted starting point for Wepwawet's operator
cockpit. It is a static, clickable design reference with representative data,
not production UI and not an executable product contract.

Open `index.html` directly in a browser. The prototype covers:

- Attention, including populated and all-clear states;
- Fleet and unit subject detail;
- operation tracking;
- impact review, including a stale review;
- focused owner approval and declined outcomes;
- passkey sign-in;
- light and dark themes;
- desktop and mobile layouts.

The prototype switcher in the lower-right corner is not product chrome. Query
parameters also select the variants:

```text
?variant=strip|narrative
?theme=light|dark
```

The four-cell `strip` state story is the selected direction. The `narrative`
variant remains only as design evidence for the rejected alternative.

Current behavior is described in [the cockpit page](../../operator/cockpit.md).
It takes precedence over the mock data and copy in this prototype.

The `brand/` directory vendors the Nostreka design-system snapshot used to
render this reference (`nostreka/brand` revision `afd62b3`). Keep it frozen with
the prototype; production implementation should consume the then-current
approved brand source rather than treating this snapshot as an independently
maintained design system.
