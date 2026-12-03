struct cfg80211_ttlm_params {
	u16 dlink[8];
	u16 ulink[8];
};

#define NL80211_EXT_FEATURE_DFS_CONCURRENT -1
#define NL80211_RRF_DFS_CONCURRENT 0

/* EFI_ACCESS_DENIED was added upstream in v6.8 */
#ifndef EFI_ACCESS_DENIED
#define EFI_ACCESS_DENIED	(15 | (1UL << (BITS_PER_LONG - 1)))
#endif
