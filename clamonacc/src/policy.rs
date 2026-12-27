//! Pure permission verdict policy. Permission responses are emitted
//! by the event loop/worker, which retain ownership of the event descriptor.
use crate::{excludes::owner::Decision, fanotify::decoder::DecodedEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanResult {
    Clean,
    Infected,
    /// A failed scan: clamd's ERROR reply, or a local failure of this one scan.
    /// An exchange with clamd that could not be completed is Skipped instead,
    /// as the C client allows it.
    Error,
    /// Not scanned: a filter such as MaxFileSize, or a failed exchange with
    /// clamd; C defaults to ALLOW.
    Skipped,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny,
    NoResponse,
    /// Owner exclusion: reply before dispatching to the scan queue.
    AllowImmediate,
}

fn is_permission(event: &DecodedEvent) -> bool {
    // Single ABI-owned predicate (GroupKind::permission_mask) covers every
    // permission kind the ABI can deliver; see its doc for the rationale.
    crate::fanotify::GroupKind::permission_mask(event.mask)
}

/// Detection always denies; failed scans deny only with OnAccessDenyOnError.
/// Notifications never receive fanotify permission replies, even on detection.
/// Workers must aggregate multiple replies with detection taking precedence
/// over errors before calling this function; diagnostic/action data stays there.
pub fn decide(event: &DecodedEvent, scan_result: ScanResult, deny_on_error: bool) -> Verdict {
    if !is_permission(event) {
        return Verdict::NoResponse;
    }
    match scan_result {
        ScanResult::Infected => Verdict::Deny,
        ScanResult::Error if deny_on_error => Verdict::Deny,
        ScanResult::Clean | ScanResult::Skipped | ScanResult::Error => Verdict::Allow,
    }
}

/// Consume OwnerFilter::check's resolved decision. UID lookup belongs to
/// the producer: fanotify metadata has a PID, not a UID. Reusing that decision
/// avoids duplicate lookups/retries. None means continue to scan dispatch;
/// Some means bypass dispatch (respond immediately only for permission events).
pub fn owner_short_circuit(
    filter: &Decision,
    event: &DecodedEvent,
    deny_on_error: bool,
) -> Option<Verdict> {
    match filter {
        Decision::Scan => None,
        // C scans events whose producer vanished. This only changes permission
        // handling when fail-closed ownership is enabled.
        Decision::VanishedOwner if !is_permission(event) || !deny_on_error => None,
        // The owner could not be determined (getpwuid failed, fds
        // exhausted). The C code treats this like a configured exclusion
        // and allows; under OnAccessDenyOnError an unknown owner is an error
        // like any other and a permission request is denied, never waved
        // through with no scan.
        Decision::VanishedOwner | Decision::ExcludeForSafety { .. } if is_permission(event) => {
            Some(if deny_on_error {
                Verdict::Deny
            } else {
                Verdict::AllowImmediate
            })
        }
        Decision::ExcludeSelf
        | Decision::ExcludeOwner
        | Decision::VanishedOwner
        | Decision::ExcludeForSafety { .. } => Some(if is_permission(event) {
            Verdict::AllowImmediate
        } else {
            Verdict::NoResponse
        }),
    }
}

#[cfg(test)]
mod tests;
