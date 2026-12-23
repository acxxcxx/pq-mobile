package io.github.armaxlab.pqmobile.solanademo

import android.app.Activity
import android.app.AlertDialog
import uniffi.pq_mobile_solana_ffi.MessageDetails

/**
 * What the user is asked to approve. Throws if any of it is not a plain transfer
 * from [own], so nothing the app cannot explain is ever offered for signing.
 */
internal fun summarize(details: MessageDetails, own: String): String {
    require(details.signers == listOf(own)) { "This message is not only for this account." }
    val transfers = details.instructions.map {
        val transfer = requireNotNull(it.transfer) { "This app only signs plain transfers." }
        "Send ${formatSol(transfer.lamports)}\nfrom ${transfer.from}\nto ${transfer.to}"
    }
    val fee = "Priority fee: ${formatSol(details.priorityFee ?: 0u)}, plus the network's base fee."
    return (transfers + fee).joinToString("\n\n")
}

/** Asks the user. Exactly one of [onYes] and [onNo] runs, unless the activity ends. */
internal fun Activity.confirm(title: String, text: String, yes: String, onYes: () -> Unit, onNo: () -> Unit) {
    val dialog = AlertDialog.Builder(this)
        .setTitle(title)
        .setMessage(text)
        .setPositiveButton(yes) { _, _ -> onYes() }
        .setNegativeButton("Cancel") { dialog, _ -> dialog.cancel() }
        .setOnCancelListener { onNo() }
        .show()
    // Ignore taps while another app draws over the dialog: they may be tricked.
    dialog.getButton(AlertDialog.BUTTON_POSITIVE).filterTouchesWhenObscured = true
}
