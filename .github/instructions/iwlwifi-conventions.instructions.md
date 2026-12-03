---
description: 'cosmetic coding conventions (naming, formatting, declaration order). Reused by the automated code review infra and coding agents.'
applyTo: 'drivers/net/wireless/**/*.{c,h},net/mac80211/**/*.{c,h},net/wireless/**/*.{c,h},include/net/mac80211.h,include/net/cfg80211.h,include/net/cfg80211-wext.h,include/net/ieee80211_radiotap.h,include/linux/ieee80211*.h,include/uapi/linux/nl80211.h'
---

# iwlwifi Coding Conventions (cosmetics)

Mechanical style rules for C code.

- Use `snake_case` for all code identifiers (variables, functions, structs, enums, ...).
- Use `SNAKE_CASE` for all macros and `#define`s.
- Indent with tabs; each tab is 8 columns.
- Keep lines within 100 columns. Do not wrap earlier at the cost of readability.
- Use SI units and symbols per the BIPM SI brochure
  (https://www.bipm.org/en/publications/si-brochure) in comments and commit messages.
- Declare local variables in reverse-christmas-tree order: sort the declaration lines
  by the full written line length (including the initializer and the trailing `;`).
  Do not reorder when it would break the code (e.g. a declaration
  uses a previously declared variable).
