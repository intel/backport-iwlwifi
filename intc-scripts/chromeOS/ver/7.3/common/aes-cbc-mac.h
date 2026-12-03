/**
 *  * aes_cmac_zeroize_key() - Zeroize an aes_cmac_key structure
 *   * @key: The location of the key structure that should be zeroized
 *    */
static inline void aes_cmac_zeroize_key(struct aes_cmac_key *key)
{
		memzero_explicit(key, sizeof(*key));
}

/**
 *  * aes_cmac_zeroize_ctx() - Zeroize an aes_cmac_ctx structure
 *   * @ctx: The location of the context that should be zeroized
 *    */
static inline void aes_cmac_zeroize_ctx(struct aes_cmac_ctx *ctx)
{
		memzero_explicit(ctx, sizeof(*ctx));
}
