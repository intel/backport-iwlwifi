---
description: 'General coding best practices for writing and modifying iwlwifi/mac80211 driver code. Reused by the automated code review infra and coding agents.'
applyTo: 'drivers/net/wireless/**/*.{c,h},net/mac80211/**/*.{c,h},net/wireless/**/*.{c,h},include/net/mac80211.h,include/net/cfg80211.h,include/net/cfg80211-wext.h,include/net/ieee80211_radiotap.h,include/linux/ieee80211*.h,include/uapi/linux/nl80211.h'
---

# iwlwifi Best Practices & Guidelines

Semantic rules for writing and modifying driver code.

## Best practices

- Perform error checking inside interface implementations and terminate gracefully
  when an error is detected.
- Header files should expose only interfaces used by other modules and files.
- Avoid unnecessary comments; keep comments concise, relevant, informative and typo-free.
- Name functions after the event or operation they handle, not their internal logic.
- Use `list_for_each_entry_safe` when an item is deleted from the list inside the loop.
- For `u8` variables, endianness does not matter.
- A variable with the `__free(...)` attribute may be declared where it is allocated,
  in the middle of the scope.
- Prefer `const` for pointer-to-struct arguments when the struct is not modified (if possible).
- Prefer compile-time checks (e.g. `BUILD_BUG_ON`) over runtime assertions when the
  condition can be validated at compile time.
