#define system_dfl_wq system_wq
#define system_percpu_wq system_wq

#define NL80211_EXT_FEATURE_ASSOC_FRAME_ENCRYPTION -1
#define NL80211_EXT_FEATURE_EPPKE -1
#define NL80211_EXT_FEATURE_IEEE8021X_AUTH -1

/*
 * 2-arg strscpy_pad compat: newer kernels infer size from sizeof(dest),
 * but this kernel requires the explicit 3-arg form.
 */
static inline ssize_t __bp_strscpy_pad(char *dst, const char *src, size_t cnt)
{
	return strscpy_pad(dst, src, cnt);
}
#undef strscpy_pad
#define __bp_strscpy_pad3(dst, src, cnt) __bp_strscpy_pad(dst, src, cnt)
#define __bp_strscpy_pad2(dst, src) __bp_strscpy_pad(dst, src, sizeof(dst))
#define __bp_strscpy_pad_pick(dst, src, cnt, fn, ...) fn
#define strscpy_pad(dst, ...) \
	__bp_strscpy_pad_pick(dst, ##__VA_ARGS__, __bp_strscpy_pad3, __bp_strscpy_pad2)(dst, __VA_ARGS__)
