# Nostreka Design System

The Brand Kit extended into UI: layered CSS tokens (primitive → semantic → component), the brand layer (type roles, lockups) and a primitive library as CSS classes. It answers one question — *how does any digital surface look and behave like part of Nostreka?* — and deliberately not *what features or flows a product has*. No screens, no shells, no Tet surfaces.

> **The Brand Kit is the single source of brand truth.** This system extends that identity into UI; it never redefines the brand. Where the two disagree, the Brand Kit wins and this is the bug.

## Source of truth and deviations

Everything here derives from `../brand-kit/index.html` (v1.1): tokens verbatim from `../brand-kit/tokens.css`, the frozen symbol, lockup and descriptor rules, the accent registry, motion and voice. Two declared deviations:

1. **Only Home, AI, Memory and Games are implemented accent contexts.** Labs, Robotics, Studio and Cloud stay reserved in the kit's registry (§05) and have no `[data-brand]` here until a product needs them.
2. **App-icon SVGs carry a real `clipPath`** for the 23 % corner radius (`../assets/app-icon-*.svg`).

## Shape: CSS-first

The contract is the CSS. There is no compiled component library, no JSX and no manifest: a consumer links `styles.css`, writes the markup documented below, and — for vertical lockups — loads `../brand-kit/descriptor.js`. This is what `nostreka/ai` consumes; it was decided over recovering the original Claude Design export (see the vault, `nostreka-brand/decisions.md`).

## Consuming

```html
<link rel="stylesheet" href="design-system/styles.css">
<script src="brand-kit/descriptor.js"></script>   <!-- only if you render vertical lockups -->
<body data-brand="home" data-theme="dark" data-density="compact"> … </body>
```

- **Context** `data-brand="home|ai|memory|games"` remaps `--accent*` and nothing else; the default (no attribute, or `master`) is ink-driven — no hue belongs to Nostreka itself.
- **Theme** `data-theme="dark"`; **density** `data-density="compact"`. Combine freely on any ancestor.
- Components read `--accent`, never a raw hue. Product context must not fork component code, geometry or spacing.

## Token architecture

| Layer | File | What it holds |
|---|---|---|
| Fonts | `tokens/fonts.css` | Schibsted Grotesk, IBM Plex Sans, IBM Plex Mono (Google Fonts CDN) |
| Primitives | `tokens/primitives.css` | kit neutrals, identity + semantic hues, radii, motion — verbatim; derived neutral ramp, spacing, border widths, elevation |
| Typography | `tokens/typography.css` | font stacks, weights, tracking, line-heights, type scale |
| Semantic | `tokens/semantic.css` | surfaces / text / borders / status per **theme** (light on `:root`, dark on `[data-theme="dark"]`) |
| Brand accents | `tokens/brand-accents.css` | `--accent*` per **context** (`[data-brand]`) × theme |
| Density | `tokens/density.css` | control heights, padding, gaps for `comfortable` (default) / `compact` |
| Components | `tokens/components.css` | the narrowest tokens components read (field, card, overlay, focus ring) |
| Brand layer | `components/nk-brand.css` | type roles and the four lockups (kit §03–§04) |
| Component styles | `components/nk-components.css` | the primitive library — states as native CSS |

Every text token meets 4.5:1 on the surfaces it is used on in both themes (kit §05); `--text-disabled` is the one exempt step. Scales (neutral ramp, spacing) are complete by design — a step without a consumer today is not dead.

## Brand bridge

- **The mark enters UI** as `../assets/symbol.svg` (currentColor) or the small-size cut `symbol-cut.svg` at ≤ 24 px; app surfaces use `app-icon-<context>.svg` or `.nk-app-icon` around the white-frame mark. Geometry is never edited.
- **Lockups** are `.nk-lockup` (P1 master; add `.nk-lockup__descriptor` for P3; `--display` for P4 on black; `--utility` for chrome under 72 px). `font-size` on the lockup is the wordmark size; floors are P1 ≥ 18 px, P3/P4 ≥ 22 px, utility ≥ 13 px — below the vertical floor switch to utility, never shrink the descriptor. `descriptor.js` sets every vertical descriptor.
- **Type roles**: `.nk-wordmark`, `.nk-display`, `.nk-h1…h3`, `.nk-body`, `.nk-code`, `.nk-section-label` (mono, uppercase, +0.12 em).
- **Tet** is the assistant persona inside Nostreka AI and the only surface with idle "living" motion. Its avatar and chat UI are not part of this library.

## Component library (CSS classes)

Actions `.nk-btn` (`--primary|--secondary|--ghost|--danger`, `--sm|--lg`, `--block`; loading = `.nk-btn__spinner` over a hidden label), `.nk-icon-btn` (`--solid|--outline`, `--sm|--lg`; always give it an `aria-label`), `.nk-link` (`--muted`, `.nk-link__external`).
Forms `.nk-field` › `.nk-label` (`__req`, `__opt`), `.nk-input`, `.nk-textarea`, `.nk-select-wrap` › `.nk-select`, `.nk-helper` (`--error`), `.nk-choice` › `.nk-check` / `.nk-radio`, `.nk-switch`; invalid = `aria-invalid="true"`.
Data display `.nk-card` (`--raised|--flat|--interactive`), `.nk-divider` (`--vertical`), `.nk-badge` (`--neutral|--accent|--solid|--success|--warning|--error|--info`, `__dot`), `.nk-tag` (`__remove`), `.nk-kv` › `__k`/`__v`, `.nk-list` › `.nk-list__item` (`--interactive`, `aria-selected`) › `__body`/`__title`/`__desc`, `.nk-table` (`--hover|--zebra`, `__num`).
Feedback `.nk-alert` (`--info|--success|--warning|--error`) › `__icon`/`__body`/`__title`, `.nk-empty` › `__icon`/`__title`/`__desc`/`__actions`, `.nk-toast` › `__icon`/`__body`/`__title`/`__close`, `.nk-tooltip`, `.nk-popover`, `.nk-scrim` › `.nk-modal` › `__header`/`__title`/`__body`/`__footer`, `.nk-progress` › `__bar` (`--indeterminate`), `.nk-spinner`, `.nk-skeleton`.
Navigation `.nk-tabs` › `.nk-tab` (`aria-selected`), `.nk-menu` › `.nk-menu-item` (`--danger`, `__icon`, `__shortcut`), `.nk-breadcrumbs` (`__sep`, `aria-current="page"`), `.nk-pagination` › `.nk-page`.
Structure `.nk-panel` › `__header`/`__body`, `.nk-scroll-area`; layout is flex/grid with `gap`.

States (hover, active, focus-visible, selected, disabled, read-only, invalid) are native CSS; use real `<button>`, `<a href>`, `<input>` elements and the `aria-*` attributes named above so keyboard focus and roles come for free.

**Loading.** The kit permits one loading animation: the opening breathes. `.nk-spinner` is the mark itself with the core scaling 0.75↔1 per `--nk-motion-breath`, repeating only while the loading state lasts. Skeletons are static blocks; an indeterminate progress bar is a static full track. Nothing rotates, nothing shimmers. `prefers-reduced-motion` freezes the mark.

**Focus.** `:focus-visible` is a 2 px accent outline with a 2 px offset (`--focus-ring`, `--focus-ring-offset`) — the gap shows whatever surface the control sits on. Never remove it.

**Links** carry a resting underline in `--accent-border` in every context, including master, and darken to the text colour on hover — a link is never distinguishable from body text by hover alone.

## Visual foundations

- **Colour.** Neutral by default — ink `#171c24` on paper `#fbfcfe` (light) / `#e8ecf2` on `#12151b` (dark). Accent appears only as identity, focus and primary action, never decoration. Two rails per context: the text rail (L ≈ 0.52, ≥ 4.5:1) on light surfaces, the field rail (L 0.78–0.80) on dark surfaces and icon fields. Identity and semantic slots are disjoint. Accent-flooded fields are marketing (chiefly Games).
- **Type.** Schibsted Grotesk 600 for wordmark, display and headings; IBM Plex Sans for body and UI; IBM Plex Mono for code, labels and metadata. Minimum UI size 11.5 px.
- **Spacing & radii.** 4 px base scale; radii 4 / 6 / 10 / 14 px and pill, app-icon corner 23 % — the kit's whole set, no oversized rounding.
- **Surfaces.** Flat neutrals, 1 px hairline borders from the neutral ramp, cards border-first; quiet cool-tinted elevation only when something floats. No gradients, glow, glass, texture, coloured shadows or accent-edged cards.
- **Motion.** Enter/exit ≤ 240 ms base, 400 ms ceiling, `cubic-bezier(.3,0,.4,1)`; content enters through the opening (scale 0.75 → 1), runs once. No rotation of the mark. Everything honours `prefers-reduced-motion`.
- **Iconography.** [Lucide](https://lucide.dev) — neutral 2 px line icons; the design system's choice, the kit names none. Icons never mimic the symbol; no emoji, no unicode-as-icons. The CLI fallback for the mark is `<>`.

## Content

Precise, self-assured, discreet: the brand carries the spine, Tet carries the warmth. Sentence case for UI text; section labels mono uppercase. Products are `Nostreka` + one English word, the descriptor never declined or translated; Polish prose declines the name freely, lockups never do. Design for full diacritics and longer Polish strings. No exclamation marks, no emoji, no superlatives, no filler.

## Caveats

- Fonts load from the Google Fonts CDN (`tokens/fonts.css`) as the kit prescribes; to self-host, replace the `@import` with local `@font-face` rules.
- `nostreka/ai` vendors this CSS and keeps its own frozen snapshot of the revision its accepted design exports were reviewed against; brand changes land here first and reach the product through a new accepted export.
