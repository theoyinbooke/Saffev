# Saffev Night Moth

![Saffev Night Moth in light and dark, single-color marks, and the macOS icons](saffev-logo-preview.png)

## Transparent logo without text

| Color | SVG | PNG |
| --- | --- | --- |
| Saffev teal `#11766E` | [SVG](saffev-mark-green.svg) | [1024 px PNG](saffev-mark-green.png) |
| Pine `#163C37` | [SVG](saffev-mark-pine.svg) | [1024 px PNG](saffev-mark-pine.png) |
| Mint `#5CC4B3` | [SVG](saffev-mark-mint.svg) | [1024 px PNG](saffev-mark-mint.png) |
| Cream `#F5F0E8` | [SVG](saffev-mark-cream.svg) | [1024 px PNG](saffev-mark-cream.png) |
| White `#FFFFFF` | [SVG](saffev-mark-white.svg) | [1024 px PNG](saffev-mark-white.png) |
| Warm ink `#1C1A16` | [SVG](saffev-mark-ink.svg) | [1024 px PNG](saffev-mark-ink.png) |

The background and the four-point opening in the moth are fully transparent in
each of these files.

## Wordmarks and application icons

| Use | Assets |
| --- | --- |
| Light backgrounds | [Mark](saffev-mark-light.svg) · [Wordmark lockup](saffev-lockup-light.svg) |
| Dark backgrounds | [Mark](saffev-mark-dark.svg) · [Wordmark lockup](saffev-lockup-dark.svg) |
| Transparent wordmark lockups | [Teal](saffev-lockup-green.svg) · [Pine](saffev-lockup-pine.svg) · [Mint](saffev-lockup-mint.svg) · [Cream](saffev-lockup-cream.svg) · [White](saffev-lockup-white.svg) · [Warm ink](saffev-lockup-ink.svg) |
| Small transparent marks | [PNG exports from 16 to 512 px](sizes/) |
| macOS status item | [16 px](sizes/saffev-menubar-16.png) · [32 px](sizes/saffev-menubar-32.png) |
| macOS Finder and Applications | [App icon SVG](../../../packaging/macos/Saffev-AppIcon.svg) · [1024 px PNG](../../../packaging/macos/Saffev-AppIcon.png) |
| Browser tabs | [Adaptive Studio favicon](../../../studio-web/favicon.svg) |

Each mark and wordmark lockup also has a matching PNG. The wordmark is outlined
in the SVG files so it renders independently of installed fonts. The status item
uses its alpha channel to let macOS supply the foreground color for the menu bar.

The [shared vector silhouette](../../../studio-web/brand-mark.svg) was traced from
the [approved illustration](source/selected-raster-reference.png). It retains the
swept wings, rounded lower lobes, and central four-point cutout. The Studio and
both menu-bar panel states use that silhouette.

To regenerate the exports after editing the shared SVG, run
`swift scripts/export-brand-assets.swift` from the repository root on macOS.
