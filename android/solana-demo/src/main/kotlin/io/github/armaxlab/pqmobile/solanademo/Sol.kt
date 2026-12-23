package io.github.armaxlab.pqmobile.solanademo

import java.math.BigDecimal

/** Decimal places of SOL: one lamport is 10^-9 SOL. */
private const val DECIMALS = 9

/**
 * Reads a typed SOL amount as lamports, or `null` if it is not a positive amount
 * that lamports can express exactly. Never rounds, and never uses floating point.
 */
internal fun parseSol(text: String): ULong? {
    if (!Regex("""\d{1,10}(\.\d{1,$DECIMALS})?""").matches(text)) return null
    // At most 10 + 9 digits, which always fits.
    return BigDecimal(text).movePointRight(DECIMALS).toBigIntegerExact().toString().toULong().takeIf { it > 0u }
}

internal fun formatSol(lamports: ULong): String =
    BigDecimal(lamports.toString()).movePointLeft(DECIMALS).stripTrailingZeros().toPlainString() + " SOL"
