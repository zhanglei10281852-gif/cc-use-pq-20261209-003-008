/*
 * Dual-generation strategy library for the compatibility bench.
 *
 * The vendor publishes one machine-code entry under two public names:
 * legacy_profile is the old compatibility interface while modern_profile
 * is the formal new-generation interface.  Both names resolve to the same
 * function address, so entry-address and entry-byte evidence can never by
 * itself decide which interface a caller used.  The two symbols stay in the
 * dynamic symbol table as independent named exports.
 */

static int shared_profile(int inlet) {
    return inlet / 10 + 47;
}

int legacy_profile(int inlet) __attribute__((alias("shared_profile")));
int modern_profile(int inlet) __attribute__((alias("shared_profile")));
