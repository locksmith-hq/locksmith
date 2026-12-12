//! Decoy secrets are never served.
//!
//! A decoy is a honey secret (`secrets.kind = 'honey'`, migration 0021). The open build makes
//! none: planting decoys, the detections that read the ledger, their tuning, signed hooks and
//! automatic response are paid features (Team and Enterprise) in the private build. What lives
//! here is the rule that holds wherever a decoy exists: the gateway's material fetch, relay,
//! Git, share, sync and new-version paths refuse it and write `honey.triggered` to the audit
//! ledger, which the notification fan-out reports like any other event.

pub mod decoy;
