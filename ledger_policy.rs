//! Explicit allowlist for Proof of Prudence ledger writes.
//!
//! Application modules must pass a typed event through this policy before
//! constructing a PrudencePost. Content and social activity are denied by
//! default. This is a policy gate, not a persistence adapter.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerEventKind {
    MembershipAdmission,
    CredentialRevocation,
    AuthorityChange,
    ModerationDecision,
    ModerationAppeal,
    CustodyReceipt,
    FinalDeliveryReceipt,
    GroupAdministrativeDecision,
    EventAdministrativeDecision,

    // Explicitly non-ledger activity:
    BoardPost,
    BoardReply,
    BoardVote,
    DirectMessage,
    GroupMessage,
    EventRsvp,
    Presence,
    CallMetadata,
    CallMedia,
    SosContent,
    Location,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerPolicyDecision {
    Allow { policy_version: u32 },
    Deny,
}

/// Default allowlist. Callers still need authorization, evidence validation,
/// minimization, and retention checks before appending a record.
pub fn evaluate(kind: LedgerEventKind) -> LedgerPolicyDecision {
    use LedgerEventKind::*;
    match kind {
        MembershipAdmission
        | CredentialRevocation
        | AuthorityChange
        | ModerationDecision
        | ModerationAppeal
        | CustodyReceipt
        | FinalDeliveryReceipt
        | GroupAdministrativeDecision
        | EventAdministrativeDecision => LedgerPolicyDecision::Allow { policy_version: 1 },
        BoardPost | BoardReply | BoardVote | DirectMessage | GroupMessage | EventRsvp
        | Presence | CallMetadata | CallMedia | SosContent | Location => LedgerPolicyDecision::Deny,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_and_selected_audit_events_are_allowlisted() {
        for kind in [
            LedgerEventKind::MembershipAdmission,
            LedgerEventKind::CredentialRevocation,
            LedgerEventKind::AuthorityChange,
            LedgerEventKind::ModerationDecision,
            LedgerEventKind::CustodyReceipt,
            LedgerEventKind::FinalDeliveryReceipt,
        ] {
            assert_eq!(
                evaluate(kind),
                LedgerPolicyDecision::Allow { policy_version: 1 }
            );
        }
    }

    #[test]
    fn personal_content_and_social_graph_events_are_denied() {
        for kind in [
            LedgerEventKind::BoardPost,
            LedgerEventKind::BoardReply,
            LedgerEventKind::BoardVote,
            LedgerEventKind::DirectMessage,
            LedgerEventKind::GroupMessage,
            LedgerEventKind::EventRsvp,
            LedgerEventKind::Presence,
            LedgerEventKind::CallMetadata,
            LedgerEventKind::CallMedia,
            LedgerEventKind::SosContent,
            LedgerEventKind::Location,
        ] {
            assert_eq!(evaluate(kind), LedgerPolicyDecision::Deny);
        }
    }
}
