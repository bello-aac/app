// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One test per server rule: genesis (wire format 11.3), append checks
//! (11.5) and the access list rules (5.4.1). These call the pure rule
//! functions directly, without a network.

mod common;

use bello_server::rules::{KeyLimits, PROPOSAL_DELAY, check_append, check_genesis};
use bello_server::state::{ProposalStatus, SpaceState};
use bello_server::status::{Detail, Status};
use bello_server::wire::{AccessOp, Flag, InnerOp, LogEntry, ProposalRef};
use common::{Dev, Log, random};

const ORIGIN: &str = "https://sync.example.org";
const NOW: u64 = 1_800_000_000;

struct H {
    log: Log,
    state: SpaceState,
    now: u64,
    limits: KeyLimits,
}

impl H {
    fn new(admin: &Dev) -> Self {
        let mut log = Log::new();
        let g = log.genesis(admin);
        let (ch, ex) = (random(), random());
        let sig = admin.conn_sig(ORIGIN, &log.space, &ch, &ex);
        let state = check_genesis(&log.space, &g, &sig, ORIGIN, &ch, &ex, NOW).unwrap();
        log.accepted(&g);
        Self {
            log,
            state,
            now: NOW,
            limits: KeyLimits::default(),
        }
    }

    fn try_append(&self, e: &LogEntry) -> Result<SpaceState, Detail> {
        check_append(&self.state, &self.log.space, e, self.now, self.limits).map_err(|r| r.detail)
    }

    fn apply(&mut self, e: &LogEntry) -> Result<(), Detail> {
        self.state = self.try_append(e)?;
        self.log.accepted(e);
        Ok(())
    }

    /// Appends `ops` signed by `signer`, with no new epoch.
    fn ops(&mut self, signer: &Dev, ops: Vec<AccessOp>) -> Result<(), Detail> {
        let e = self.log.entry(signer, ops);
        self.apply(&e)
    }

    fn flag(&self, d: &Dev) -> Option<Flag> {
        self.state.device(&d.id()).map(|e| e.flag)
    }

    fn head_ref(&self) -> ProposalRef {
        ProposalRef {
            seq: self.log.head_seq,
            hash: self.log.head_hash,
        }
    }
}

fn genesis_result(log: &Log, admin: &Dev, e: &LogEntry) -> Result<SpaceState, Detail> {
    let (ch, ex) = (random(), random());
    let sig = admin.conn_sig(ORIGIN, &log.space, &ch, &ex);
    check_genesis(&log.space, e, &sig, ORIGIN, &ch, &ex, NOW).map_err(|r| r.detail)
}

#[test]
fn genesis_accepts_one_admin_key() {
    let admin = Dev::admin();
    let h = H::new(&admin);
    assert_eq!(h.state.access.len(), 1);
    let e = &h.state.access[0];
    assert_eq!(e.flag, Flag::Admin);
    assert_eq!(e.sponsor, None);
    assert_eq!(e.device_id, admin.id());
    assert_eq!(h.state.epoch, 0);
    assert_eq!(h.state.head_seq, 0);
}

#[test]
fn genesis_refusals() {
    let admin = Dev::admin();
    let log = Log::new();

    let mut other_space = log.clone();
    other_space.space = random();
    let e = other_space.genesis(&admin);
    assert_eq!(
        genesis_result(&log, &admin, &e).err(),
        Some(Detail::WrongSpace)
    );

    let shape = |f: &dyn Fn(&mut common::Draft)| {
        let g = log.genesis(&admin);
        let mut d = common::Draft {
            header: g.header.clone(),
            body: g.body.clone(),
            wraps: g.wraps_bytes.clone(),
        };
        f(&mut d);
        genesis_result(&log, &admin, &d.sign(&admin)).err()
    };
    assert_eq!(shape(&|d| d.header.seq = 1), Some(Detail::GenesisShape));
    assert_eq!(
        shape(&|d| d.header.prev_hash = [1; 32]),
        Some(Detail::GenesisShape)
    );
    assert_eq!(
        shape(&|d| d.header.new_epoch = false),
        Some(Detail::GenesisShape)
    );
    assert_eq!(
        shape(&|d| d.header.body_epoch = 1),
        Some(Detail::GenesisShape)
    );
    assert_eq!(shape(&|d| d.wraps = None), Some(Detail::WrapsRequired));
    assert_eq!(
        shape(&|d| d.header.ops = vec![admin.add_as(Flag::Member)]),
        Some(Detail::GenesisShape)
    );
    let second = Dev::admin();
    assert_eq!(
        shape(&|d| d.header.ops.push(second.add())),
        Some(Detail::GenesisShape)
    );
    assert_eq!(
        shape(&|d| d.header.signer = admin.id()),
        Some(Detail::UnknownSigner)
    );

    // Signed by another key.
    let g = log.genesis(&admin);
    let d = common::Draft {
        header: g.header.clone(),
        body: g.body.clone(),
        wraps: g.wraps_bytes.clone(),
    };
    let forged = d.sign_with(&Dev::admin().content);
    assert_eq!(
        genesis_result(&log, &admin, &forged).err(),
        Some(Detail::BadLogSignature)
    );

    // Body changed after signing.
    let mut g = log.genesis(&admin);
    g.body.push(0);
    assert_eq!(
        genesis_result(&log, &admin, &g).err(),
        Some(Detail::BodyHash)
    );

    // Wraps changed after signing.
    let mut g = log.genesis(&admin);
    g.wraps_bytes = Some(common::wraps(1));
    assert_eq!(
        genesis_result(&log, &admin, &g).err(),
        Some(Detail::WrapsHash)
    );

    // Connection signature over a different exporter value.
    let g = log.genesis(&admin);
    let (ch, ex) = (random(), random());
    let sig = admin.conn_sig(ORIGIN, &log.space, &ch, &random());
    assert_eq!(
        check_genesis(&log.space, &g, &sig, ORIGIN, &ch, &ex, NOW)
            .err()
            .map(|r| r.detail),
        Some(Detail::BadConnectionSignature)
    );
    // Or for another origin.
    let sig = admin.conn_sig("https://other.example.org", &log.space, &ch, &ex);
    assert_eq!(
        check_genesis(&log.space, &g, &sig, ORIGIN, &ch, &ex, NOW)
            .err()
            .map(|r| r.detail),
        Some(Detail::BadConnectionSignature)
    );
}

#[test]
fn genesis_refuses_equal_or_invalid_keys() {
    let admin = Dev::admin();
    let log = Log::new();
    let g = log.genesis(&admin);
    let mut d = common::Draft {
        header: g.header.clone(),
        body: g.body.clone(),
        wraps: g.wraps_bytes.clone(),
    };
    if let AccessOp::Add(a) = &mut d.header.ops[0] {
        a.content = a.log.unwrap();
    }
    assert_eq!(
        genesis_result(&log, &admin, &d.sign(&admin)).err(),
        Some(Detail::SameContentAndLogKey)
    );

    let mut d = common::Draft {
        header: g.header.clone(),
        body: g.body.clone(),
        wraps: g.wraps_bytes.clone(),
    };
    if let AccessOp::Add(a) = &mut d.header.ops[0] {
        // The identity point: small order, refused as a key.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        a.content = identity;
    }
    assert_eq!(
        genesis_result(&log, &admin, &d.sign(&admin)).err(),
        Some(Detail::InvalidKey)
    );
}

#[test]
fn compare_and_swap_on_seq_and_prev_hash() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let mut d = h.log.draft(&admin, vec![]);
    d.header.seq = 2;
    assert_eq!(h.try_append(&d.sign(&admin)).err(), Some(Detail::Conflict));
    let mut d = h.log.draft(&admin, vec![]);
    d.header.prev_hash = [9; 32];
    assert_eq!(h.try_append(&d.sign(&admin)).err(), Some(Detail::Conflict));
    // The same entry twice: the second loses.
    let e = h.log.entry(&admin, vec![]);
    let before = h.log.clone();
    h.apply(&e).unwrap();
    let replay = check_append(&h.state, &before.space, &e, NOW, h.limits).unwrap_err();
    assert_eq!(replay.status, Status::Conflict);
}

#[test]
fn signer_must_be_a_log_key_on_the_list_and_sign_validly() {
    let admin = Dev::admin();
    let h = H::new(&admin);
    let stranger = Dev::admin();
    assert_eq!(
        h.try_append(&h.log.entry(&stranger, vec![])).err(),
        Some(Detail::UnknownSigner)
    );
    // The content key id is not a log signer id.
    let mut d = h.log.draft(&admin, vec![]);
    d.header.signer = admin.id();
    assert_eq!(
        h.try_append(&d.sign_with(&admin.content)).err(),
        Some(Detail::UnknownSigner)
    );
    // The admin's signer id with someone else's signature.
    let d = h.log.draft(&admin, vec![]);
    assert_eq!(
        h.try_append(&d.sign_with(stranger.log_key())).err(),
        Some(Detail::BadLogSignature)
    );
}

#[test]
fn body_and_wraps_must_match_header_hashes() {
    let admin = Dev::admin();
    let h = H::new(&admin);
    let mut e = h.log.entry(&admin, vec![]);
    e.body[0] ^= 1;
    assert_eq!(h.try_append(&e).err(), Some(Detail::BodyHash));
    let mut e = h.log.draft(&admin, vec![]).with_wraps().sign(&admin);
    e.wraps_bytes = Some(common::wraps(1));
    assert_eq!(h.try_append(&e).err(), Some(Detail::WrapsHash));
}

#[test]
fn epoch_number_and_commitment() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    // Same epoch claiming to start a new one.
    let mut d = h.log.draft(&admin, vec![]);
    d.header.new_epoch = true;
    assert_eq!(
        h.try_append(&d.sign(&admin)).err(),
        Some(Detail::EpochNumber)
    );
    // Next epoch without the flag.
    let mut d = h.log.draft(&admin, vec![]);
    d.header.body_epoch = 1;
    assert_eq!(
        h.try_append(&d.sign(&admin)).err(),
        Some(Detail::EpochNumber)
    );
    // Skipping an epoch.
    let mut d = h.log.draft(&admin, vec![]).new_epoch();
    d.header.body_epoch = 2;
    assert_eq!(
        h.try_append(&d.sign(&admin)).err(),
        Some(Detail::EpochNumber)
    );
    // A different commitment in the same epoch.
    let mut d = h.log.draft(&admin, vec![]);
    d.header.epoch_key_id = random();
    assert_eq!(
        h.try_append(&d.sign(&admin)).err(),
        Some(Detail::EpochKeyId)
    );
    // A rotate.
    let e = h.log.draft(&admin, vec![]).new_epoch().sign(&admin);
    h.apply(&e).unwrap();
    assert_eq!(h.state.epoch, 1);
    assert_eq!(h.state.epoch_key_id, e.header.epoch_key_id);
    assert_eq!(h.state.epoch_started_seq, 1);
    h.ops(&admin, vec![]).unwrap();
}

#[test]
fn admin_adds_keys_with_any_flag_but_one_recovery() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let (a2, m, d, r) = (Dev::admin(), Dev::member(), Dev::device(), Dev::recovery());
    h.ops(&admin, vec![a2.add(), m.add(), d.add(), r.add()])
        .unwrap();
    assert_eq!(h.flag(&a2), Some(Flag::Admin));
    assert_eq!(h.flag(&m), Some(Flag::Member));
    assert_eq!(h.flag(&d), Some(Flag::Device));
    assert_eq!(h.flag(&r), Some(Flag::Recovery));
    assert_eq!(h.state.device(&m.id()).unwrap().sponsor, Some(admin.id()));
    assert_eq!(
        h.ops(&admin, vec![Dev::recovery().add()]),
        Err(Detail::OpNotAllowed)
    );
}

#[test]
fn add_key_rules() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let m = Dev::member();
    // A member key with no log key, a device key with one.
    assert_eq!(
        h.ops(&admin, vec![m.add_as(Flag::Device)]),
        Err(Detail::LogKeyPresence)
    );
    let d = Dev::device();
    let mut op = d.add_op();
    op.flag = Flag::Member;
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Add(op)]),
        Err(Detail::LogKeyPresence)
    );
    // Same key twice in one entry, or a key already on the list.
    assert_eq!(h.ops(&admin, vec![m.add(), m.add()]), Err(Detail::KeyInUse));
    h.ops(&admin, vec![m.add()]).unwrap();
    assert_eq!(h.ops(&admin, vec![m.add()]), Err(Detail::KeyInUse));
    // A new device whose content key is an existing log key.
    let mut op = Dev::member().add_op();
    op.content = m.log_pub().unwrap();
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Add(op)]),
        Err(Detail::KeyInUse)
    );
    // Content and log key equal.
    let mut op = Dev::member().add_op();
    op.log = Some(op.content);
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Add(op)]),
        Err(Detail::SameContentAndLogKey)
    );
}

#[test]
fn key_cap() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    h.limits = KeyLimits { max_device_keys: 3 };
    h.ops(&admin, vec![Dev::member().add(), Dev::device().add()])
        .unwrap();
    assert_eq!(
        h.ops(&admin, vec![Dev::member().add()]),
        Err(Detail::KeyCap)
    );
    // The recovery key doesn't count against the cap.
    h.ops(&admin, vec![Dev::recovery().add()]).unwrap();
}

#[test]
fn member_adds_members_only_and_sponsors_them() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let m = Dev::member();
    h.ops(&admin, vec![m.add()]).unwrap();
    let m2 = Dev::member();
    h.ops(&m, vec![m2.add()]).unwrap();
    assert_eq!(h.state.device(&m2.id()).unwrap().sponsor, Some(m.id()));
    for op in [
        Dev::admin().add(),
        Dev::device().add(),
        Dev::recovery().add(),
    ] {
        assert_eq!(h.ops(&m, vec![op]), Err(Detail::OpNotAllowed));
    }
}

#[test]
fn removal_rules() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let (m1, m2, r) = (Dev::member(), Dev::member(), Dev::recovery());
    h.ops(&admin, vec![m1.add(), m2.add(), r.add()]).unwrap();
    let m3 = Dev::member();
    h.ops(&m1, vec![m3.add()]).unwrap();

    // A member can't remove a device it didn't sponsor.
    assert_eq!(
        h.ops(&m1, vec![AccessOp::Remove(m2.id())]),
        Err(Detail::OpNotAllowed)
    );
    // Nor the admin.
    assert_eq!(
        h.ops(&m1, vec![AccessOp::Remove(admin.id())]),
        Err(Detail::OpNotAllowed)
    );
    // An admin can't remove the recovery key outside a delayed action.
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Remove(r.id())]),
        Err(Detail::OpNotAllowed)
    );
    // A device that isn't there.
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Remove(random())]),
        Err(Detail::NoSuchDevice)
    );
    // A member removes the device it sponsored (starting a new epoch).
    let e = h
        .log
        .draft(&m1, vec![AccessOp::Remove(m3.id())])
        .new_epoch()
        .sign(&m1);
    h.apply(&e).unwrap();
    assert_eq!(h.flag(&m3), None);
    // An admin removes any member.
    let e = h
        .log
        .draft(&admin, vec![AccessOp::Remove(m2.id())])
        .new_epoch()
        .sign(&admin);
    h.apply(&e).unwrap();
    assert_eq!(h.flag(&m2), None);
    assert_eq!(h.state.self_removed, None);
}

#[test]
fn self_removal_needs_a_new_epoch_from_another_device() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let m = Dev::member();
    h.ops(&admin, vec![m.add()]).unwrap();
    h.ops(&m, vec![AccessOp::Remove(m.id())]).unwrap();
    assert_eq!(h.state.self_removed, Some(m.id()));
    // No new epoch: refused.
    assert_eq!(h.ops(&admin, vec![]), Err(Detail::SelfRemovalNeedsNewEpoch));
    // A rotate by a remaining device.
    let e = h.log.draft(&admin, vec![]).new_epoch().sign(&admin);
    h.apply(&e).unwrap();
    assert_eq!(h.state.self_removed, None);
    h.ops(&admin, vec![]).unwrap();
}

#[test]
fn self_removal_rule_refuses_the_same_signer() {
    // A member removes itself and adds the same keys back in one entry, so
    // its key is still on the list; the next entry must still come from a
    // different device.
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let m = Dev::member();
    h.ops(&admin, vec![m.add()]).unwrap();
    h.ops(&m, vec![AccessOp::Remove(m.id()), m.add()]).unwrap();
    assert_eq!(h.state.self_removed, Some(m.id()));
    let e = h.log.draft(&m, vec![]).new_epoch().sign(&m);
    assert_eq!(
        h.try_append(&e).err(),
        Some(Detail::SelfRemovalNeedsNewEpoch)
    );
    let e = h.log.draft(&admin, vec![]).new_epoch().sign(&admin);
    h.apply(&e).unwrap();
}

#[test]
fn set_flag_rules() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let (m, d) = (Dev::member(), Dev::device());
    h.ops(&admin, vec![m.add(), d.add()]).unwrap();
    // Members can't promote.
    let m2 = Dev::member();
    h.ops(&admin, vec![m2.add()]).unwrap();
    assert_eq!(
        h.ops(&m, vec![AccessOp::SetFlag(m2.id(), Flag::Admin)]),
        Err(Detail::OpNotAllowed)
    );
    // Device keys can't be promoted.
    assert_eq!(
        h.ops(&admin, vec![AccessOp::SetFlag(d.id(), Flag::Admin)]),
        Err(Detail::OpNotAllowed)
    );
    h.ops(&admin, vec![AccessOp::SetFlag(m.id(), Flag::Admin)])
        .unwrap();
    assert_eq!(h.flag(&m), Some(Flag::Admin));
    // Demoting an admin only as a delayed action.
    assert_eq!(
        h.ops(&admin, vec![AccessOp::SetFlag(m.id(), Flag::Member)]),
        Err(Detail::OpNotAllowed)
    );
}

#[test]
fn never_leave_the_list_without_an_admin() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let m = Dev::member();
    h.ops(&admin, vec![m.add()]).unwrap();
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Remove(admin.id())]),
        Err(Detail::LastAdmin)
    );
    // With a second admin, leaving is fine.
    h.ops(&admin, vec![AccessOp::SetFlag(m.id(), Flag::Admin)])
        .unwrap();
    h.ops(&admin, vec![AccessOp::Remove(admin.id())]).unwrap();
}

#[test]
fn entries_are_atomic() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let m = Dev::member();
    let before = h.state.clone();
    assert_eq!(
        h.ops(&admin, vec![m.add(), AccessOp::Remove(random())]),
        Err(Detail::NoSuchDevice)
    );
    assert_eq!(h.state, before);
}

#[test]
fn delayed_demotion() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let (a2, a3) = (Dev::admin(), Dev::admin());
    h.ops(&admin, vec![a2.add(), a3.add()]).unwrap();
    h.ops(
        &admin,
        vec![AccessOp::Propose(vec![InnerOp::SetFlag(
            a2.id(),
            Flag::Member,
        )])],
    )
    .unwrap();
    let r = h.head_ref();
    assert_eq!(h.state.proposals[0].status, ProposalStatus::Pending);
    // Members can't propose.
    let m = Dev::member();
    h.ops(&admin, vec![m.add()]).unwrap();
    assert_eq!(
        h.ops(&m, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])]),
        Err(Detail::OpNotAllowed)
    );
    // Not before 72 hours.
    h.now += PROPOSAL_DELAY - 1;
    assert_eq!(
        h.ops(&a3, vec![AccessOp::Execute(r)]),
        Err(Detail::ProposalTooEarly)
    );
    // Clients run the same rules without the delay, which they can't
    // check (wire format section 5.9): the early execute isn't a forgery.
    let early = h.log.entry(&a3, vec![AccessOp::Execute(r)]);
    assert!(
        bello_log::rules::check_append(
            &h.state,
            &h.log.space,
            &early,
            h.now,
            KeyLimits::default(),
            bello_log::rules::Delay::Unchecked,
        )
        .is_ok()
    );
    // Members can't execute an admin proposal.
    h.now += 1;
    assert_eq!(
        h.ops(&m, vec![AccessOp::Execute(r)]),
        Err(Detail::OpNotAllowed)
    );
    // A wrong reference.
    let wrong = ProposalRef {
        seq: r.seq,
        hash: random(),
    };
    assert_eq!(
        h.ops(&a3, vec![AccessOp::Execute(wrong)]),
        Err(Detail::NoSuchProposal)
    );
    h.ops(&a3, vec![AccessOp::Execute(r)]).unwrap();
    assert_eq!(h.flag(&a2), Some(Flag::Member));
    assert_eq!(h.state.proposals[0].status, ProposalStatus::Executed);
    // Not twice.
    assert_eq!(
        h.ops(&a3, vec![AccessOp::Execute(r)]),
        Err(Detail::ProposalNotPending)
    );
}

#[test]
fn cancel_rules() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let (a2, m) = (Dev::admin(), Dev::member());
    h.ops(&admin, vec![a2.add(), m.add()]).unwrap();
    h.ops(&admin, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
        .unwrap();
    let r = h.head_ref();
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Cancel(r)]),
        Err(Detail::OpNotAllowed),
        "the proposer can't cancel"
    );
    assert_eq!(
        h.ops(&m, vec![AccessOp::Cancel(r)]),
        Err(Detail::OpNotAllowed),
        "members can't cancel"
    );
    h.ops(&a2, vec![AccessOp::Cancel(r)]).unwrap();
    assert_eq!(h.state.proposals[0].status, ProposalStatus::Cancelled);
    h.now += PROPOSAL_DELAY;
    assert_eq!(
        h.ops(&a2, vec![AccessOp::Execute(r)]),
        Err(Detail::ProposalNotPending)
    );
}

#[test]
fn proposals_lapse_when_the_proposer_leaves() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let a2 = Dev::admin();
    h.ops(&admin, vec![a2.add()]).unwrap();
    h.ops(&a2, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
        .unwrap();
    let r = h.head_ref();
    let e = h
        .log
        .draft(&admin, vec![AccessOp::Remove(a2.id())])
        .new_epoch()
        .sign(&admin);
    h.apply(&e).unwrap();
    assert_eq!(h.state.proposals[0].status, ProposalStatus::Lapsed);
    h.now += PROPOSAL_DELAY;
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Execute(r)]),
        Err(Detail::ProposalNotPending)
    );
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Cancel(r)]),
        Err(Detail::ProposalNotPending)
    );
}

#[test]
fn delete_space_as_a_delayed_action() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let a2 = Dev::admin();
    h.ops(&admin, vec![a2.add()]).unwrap();
    h.ops(&admin, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
        .unwrap();
    let r = h.head_ref();
    h.now += PROPOSAL_DELAY;
    h.ops(&a2, vec![AccessOp::Execute(r)]).unwrap();
    assert_eq!(h.state.deleted_at, Some(h.now));
    assert_eq!(h.ops(&admin, vec![]), Err(Detail::Deleted));
}

#[test]
fn replacing_the_recovery_key() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let (a2, r1, r2) = (Dev::admin(), Dev::recovery(), Dev::recovery());
    h.ops(&admin, vec![a2.add(), r1.add()]).unwrap();
    h.ops(
        &admin,
        vec![AccessOp::Propose(vec![
            InnerOp::Remove(r1.id()),
            InnerOp::Add(r2.add_op()),
        ])],
    )
    .unwrap();
    let r = h.head_ref();
    h.now += PROPOSAL_DELAY;
    let e = h
        .log
        .draft(&a2, vec![AccessOp::Execute(r)])
        .new_epoch()
        .sign(&a2);
    h.apply(&e).unwrap();
    assert_eq!(h.flag(&r1), None);
    assert_eq!(h.flag(&r2), Some(Flag::Recovery));
}

/// The kit recovery flow: the recovery key adds a pending admin, which
/// activates itself after 72 hours.
#[test]
fn recovery_activation() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let rec = Dev::recovery();
    h.ops(&admin, vec![rec.add()]).unwrap();
    let pending = Dev::member();
    let recovery_ops = |p: &Dev| {
        vec![
            p.add(),
            AccessOp::Propose(vec![InnerOp::SetFlag(p.id(), Flag::Admin)]),
        ]
    };

    // Anything else from the recovery key is refused.
    assert_eq!(h.ops(&rec, vec![]), Err(Detail::RecoveryShape));
    assert_eq!(h.ops(&rec, vec![pending.add()]), Err(Detail::RecoveryShape));
    let other = Dev::member();
    assert_eq!(
        h.ops(
            &rec,
            vec![
                pending.add(),
                AccessOp::Propose(vec![InnerOp::SetFlag(other.id(), Flag::Admin)])
            ]
        ),
        Err(Detail::RecoveryShape)
    );
    assert_eq!(
        h.ops(
            &rec,
            vec![
                pending.add_as(Flag::Admin),
                AccessOp::Propose(vec![InnerOp::SetFlag(pending.id(), Flag::Admin)])
            ]
        ),
        Err(Detail::RecoveryShape)
    );

    h.ops(&rec, recovery_ops(&pending)).unwrap();
    let r = h.head_ref();
    assert_eq!(h.flag(&pending), Some(Flag::Member));
    assert_eq!(h.state.proposals[0].proposer, rec.id());
    // Only one pending recovery at a time.
    assert_eq!(
        h.ops(&rec, recovery_ops(&Dev::member())),
        Err(Detail::RecoveryPending)
    );
    // Another member can't execute it.
    let m = Dev::member();
    h.ops(&admin, vec![m.add()]).unwrap();
    h.now += PROPOSAL_DELAY;
    assert_eq!(
        h.ops(&m, vec![AccessOp::Execute(r)]),
        Err(Detail::OpNotAllowed)
    );
    h.ops(&pending, vec![AccessOp::Execute(r)]).unwrap();
    assert_eq!(h.flag(&pending), Some(Flag::Admin));
}

#[test]
fn cancelled_recovery_removes_the_pending_device() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let rec = Dev::recovery();
    h.ops(&admin, vec![rec.add()]).unwrap();
    let pending = Dev::member();
    h.ops(
        &rec,
        vec![
            pending.add(),
            AccessOp::Propose(vec![InnerOp::SetFlag(pending.id(), Flag::Admin)]),
        ],
    )
    .unwrap();
    let r = h.head_ref();
    // Type 14 cancelling a recovery: cancel, then remove, with a new epoch.
    let e = h
        .log
        .draft(
            &admin,
            vec![AccessOp::Cancel(r), AccessOp::Remove(pending.id())],
        )
        .new_epoch()
        .sign(&admin);
    h.apply(&e).unwrap();
    assert_eq!(h.flag(&pending), None);
    assert_eq!(h.state.proposals[0].status, ProposalStatus::Cancelled);
    // The recovery key may start another recovery.
    let p2 = Dev::member();
    h.ops(
        &rec,
        vec![
            p2.add(),
            AccessOp::Propose(vec![InnerOp::SetFlag(p2.id(), Flag::Admin)]),
        ],
    )
    .unwrap();
}

#[test]
fn recovery_lapses_when_its_device_is_removed() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let rec = Dev::recovery();
    h.ops(&admin, vec![rec.add()]).unwrap();
    let pending = Dev::member();
    h.ops(
        &rec,
        vec![
            pending.add(),
            AccessOp::Propose(vec![InnerOp::SetFlag(pending.id(), Flag::Admin)]),
        ],
    )
    .unwrap();
    let e = h
        .log
        .draft(&admin, vec![AccessOp::Remove(pending.id())])
        .new_epoch()
        .sign(&admin);
    h.apply(&e).unwrap();
    assert_eq!(h.state.proposals[0].status, ProposalStatus::Lapsed);
}

#[test]
fn device_keys_cannot_sign() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let d = Dev::device();
    h.ops(&admin, vec![d.add()]).unwrap();
    // A device key's id is not a log signer id (it has no log key).
    let e = h.log.entry(&d, vec![]);
    assert_eq!(h.try_append(&e).err(), Some(Detail::UnknownSigner));
}

#[test]
fn state_survives_storage_encoding() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let (a2, rec, d) = (Dev::admin(), Dev::recovery(), Dev::device());
    h.ops(&admin, vec![a2.add(), rec.add(), d.add()]).unwrap();
    h.ops(&admin, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
        .unwrap();
    let decoded = SpaceState::decode(&h.state.encode()).unwrap();
    assert_eq!(decoded, h.state);
    assert_eq!(decoded.head_hash, h.log.head_hash);
}

/// Lapses take effect at once: an op after the one that removes the
/// proposer can't cancel (or execute) its proposal.
#[test]
fn cancel_after_removing_the_proposer_in_one_entry_is_refused() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let p = Dev::admin();
    h.ops(&admin, vec![p.add()]).unwrap();
    h.ops(&p, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
        .unwrap();
    let r = h.head_ref();
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Remove(p.id()), AccessOp::Cancel(r)]),
        Err(Detail::ProposalNotPending)
    );
}

/// Removing and re-adding the proposer's key in one entry still lapses its
/// proposals.
#[test]
fn remove_then_re_add_in_one_entry_lapses_proposals() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let p = Dev::admin();
    h.ops(&admin, vec![p.add()]).unwrap();
    h.ops(&p, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
        .unwrap();
    let r = h.head_ref();
    h.ops(&admin, vec![AccessOp::Remove(p.id()), p.add()])
        .unwrap();
    assert_eq!(h.flag(&p), Some(Flag::Admin));
    assert_eq!(h.state.proposals[0].status, ProposalStatus::Lapsed);
    h.now += PROPOSAL_DELAY;
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Execute(r)]),
        Err(Detail::ProposalNotPending)
    );
}

/// An admin-member-admin flip inside one entry lapses the proposer's
/// proposals.
#[test]
fn flag_flip_in_one_entry_lapses_proposals() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let p = Dev::admin();
    h.ops(&admin, vec![p.add()]).unwrap();
    h.ops(
        &admin,
        vec![AccessOp::Propose(vec![InnerOp::SetFlag(
            p.id(),
            Flag::Member,
        )])],
    )
    .unwrap();
    let demote = h.head_ref();
    h.ops(&p, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
        .unwrap();
    let delete = h.head_ref();
    h.now += PROPOSAL_DELAY;
    h.ops(
        &admin,
        vec![
            AccessOp::Execute(demote),
            AccessOp::SetFlag(p.id(), Flag::Admin),
        ],
    )
    .unwrap();
    assert_eq!(h.flag(&p), Some(Flag::Admin));
    let status = |r: ProposalRef| {
        h.state
            .proposals
            .iter()
            .find(|x| x.reference == r)
            .unwrap()
            .status
    };
    assert_eq!(status(demote), ProposalStatus::Executed);
    assert_eq!(status(delete), ProposalStatus::Lapsed);
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Execute(delete)]),
        Err(Detail::ProposalNotPending)
    );
}

/// A proposal whose inner ops remove its own proposer still executes; the
/// proposer's other proposals lapse.
#[test]
fn execute_removing_its_own_proposer() {
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let p = Dev::admin();
    h.ops(&admin, vec![p.add()]).unwrap();
    h.ops(&p, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
        .unwrap();
    let other = h.head_ref();
    h.ops(&p, vec![AccessOp::Propose(vec![InnerOp::Remove(p.id())])])
        .unwrap();
    let leave = h.head_ref();
    h.now += PROPOSAL_DELAY;
    let e = h
        .log
        .draft(&admin, vec![AccessOp::Execute(leave)])
        .new_epoch()
        .sign(&admin);
    h.apply(&e).unwrap();
    assert_eq!(h.flag(&p), None);
    let status = |r: ProposalRef| {
        h.state
            .proposals
            .iter()
            .find(|x| x.reference == r)
            .unwrap()
            .status
    };
    assert_eq!(status(leave), ProposalStatus::Executed);
    assert_eq!(status(other), ProposalStatus::Lapsed);
}

/// A member never removes the recovery key, even one it sponsored (here,
/// an admin that added it and was later demoted). It may remove other keys
/// it sponsored whatever their flag, with the last-admin rule as backstop.
#[test]
fn members_never_remove_the_recovery_key() {
    let a1 = Dev::admin();
    let mut h = H::new(&a1);
    let (a2, rec) = (Dev::admin(), Dev::recovery());
    h.ops(&a1, vec![a2.add(), rec.add()]).unwrap();
    let m2 = Dev::member();
    h.ops(&a1, vec![m2.add()]).unwrap();
    h.ops(
        &a2,
        vec![AccessOp::Propose(vec![InnerOp::SetFlag(
            a1.id(),
            Flag::Member,
        )])],
    )
    .unwrap();
    let r = h.head_ref();
    h.now += PROPOSAL_DELAY;
    h.ops(&a2, vec![AccessOp::Execute(r)]).unwrap();
    assert_eq!(h.flag(&a1), Some(Flag::Member));
    assert_eq!(h.state.device(&rec.id()).unwrap().sponsor, Some(a1.id()));
    assert_eq!(
        h.ops(&a1, vec![AccessOp::Remove(rec.id())]),
        Err(Detail::OpNotAllowed)
    );
    // A sponsored device promoted to admin may still be removed by its
    // sponsor.
    h.ops(&a2, vec![AccessOp::SetFlag(m2.id(), Flag::Admin)])
        .unwrap();
    let e = h
        .log
        .draft(&a1, vec![AccessOp::Remove(m2.id())])
        .new_epoch()
        .sign(&a1);
    h.apply(&e).unwrap();
    assert_eq!(h.flag(&m2), None);
}

#[test]
fn pending_admin_proposals_are_capped_but_never_block_recovery() {
    use bello_server::rules::MAX_PENDING_PROPOSALS;
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let rec = Dev::recovery();
    h.ops(&admin, vec![rec.add()]).unwrap();
    for _ in 0..MAX_PENDING_PROPOSALS {
        h.ops(&admin, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
            .unwrap();
    }
    assert_eq!(
        h.ops(&admin, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])]),
        Err(Detail::TooManyProposals)
    );
    let pending = Dev::member();
    h.ops(
        &rec,
        vec![
            pending.add(),
            AccessOp::Propose(vec![InnerOp::SetFlag(pending.id(), Flag::Admin)]),
        ],
    )
    .unwrap();
}

#[test]
fn resolved_proposals_are_pruned() {
    use bello_server::rules::KEPT_RESOLVED_PROPOSALS;
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let a2 = Dev::admin();
    h.ops(&admin, vec![a2.add()]).unwrap();
    for _ in 0..KEPT_RESOLVED_PROPOSALS + 10 {
        h.ops(&admin, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
            .unwrap();
        let r = h.head_ref();
        h.ops(&a2, vec![AccessOp::Cancel(r)]).unwrap();
    }
    h.ops(&admin, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
        .unwrap();
    let resolved = h
        .state
        .proposals
        .iter()
        .filter(|p| p.status != ProposalStatus::Pending)
        .count();
    assert_eq!(resolved, KEPT_RESOLVED_PROPOSALS);
    assert_eq!(h.state.proposals.len(), KEPT_RESOLVED_PROPOSALS + 1);
    // The latest are kept.
    assert_eq!(
        h.state.proposals.last().unwrap().status,
        ProposalStatus::Pending
    );
}

/// Pruning never drops the latest recovery proposal: its receive time
/// limits kit recoveries on a space over quota.
#[test]
fn pruning_keeps_the_latest_recovery_proposal() {
    use bello_server::rules::KEPT_RESOLVED_PROPOSALS;
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let (a2, rec) = (Dev::admin(), Dev::recovery());
    h.ops(&admin, vec![a2.add(), rec.add()]).unwrap();
    let pending = Dev::member();
    h.ops(
        &rec,
        vec![
            pending.add(),
            AccessOp::Propose(vec![InnerOp::SetFlag(pending.id(), Flag::Admin)]),
        ],
    )
    .unwrap();
    let r = h.head_ref();
    let e = h
        .log
        .draft(
            &admin,
            vec![AccessOp::Cancel(r), AccessOp::Remove(pending.id())],
        )
        .new_epoch()
        .sign(&admin);
    h.apply(&e).unwrap();
    for _ in 0..KEPT_RESOLVED_PROPOSALS + 5 {
        h.ops(&admin, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
            .unwrap();
        let p = h.head_ref();
        h.ops(&a2, vec![AccessOp::Cancel(p)]).unwrap();
    }
    assert!(
        h.state
            .proposals
            .iter()
            .any(|p| p.reference == r && p.proposer_flag == Flag::Recovery)
    );
    assert_eq!(h.state.proposals.len(), KEPT_RESOLVED_PROPOSALS + 1);
}

/// When the latest recovery proposal is itself among the most recent
/// resolved ones, it doesn't take one of their places: the server keeps it
/// and the 64 most recent others, 65 resolved in all (wire format 11.4,
/// type 10 field 2).
#[test]
fn pruning_keeps_a_recent_recovery_proposal_and_64_others() {
    use bello_server::rules::KEPT_RESOLVED_PROPOSALS;
    let admin = Dev::admin();
    let mut h = H::new(&admin);
    let (a2, rec) = (Dev::admin(), Dev::recovery());
    h.ops(&admin, vec![a2.add(), rec.add()]).unwrap();
    for _ in 0..KEPT_RESOLVED_PROPOSALS + 5 {
        h.ops(&admin, vec![AccessOp::Propose(vec![InnerOp::DeleteSpace])])
            .unwrap();
        let p = h.head_ref();
        h.ops(&a2, vec![AccessOp::Cancel(p)]).unwrap();
    }
    let pending = Dev::member();
    h.ops(
        &rec,
        vec![
            pending.add(),
            AccessOp::Propose(vec![InnerOp::SetFlag(pending.id(), Flag::Admin)]),
        ],
    )
    .unwrap();
    let r = h.head_ref();
    let e = h
        .log
        .draft(
            &admin,
            vec![AccessOp::Cancel(r), AccessOp::Remove(pending.id())],
        )
        .new_epoch()
        .sign(&admin);
    h.apply(&e).unwrap();
    let proposals = &h.state.proposals;
    assert_eq!(proposals.len(), KEPT_RESOLVED_PROPOSALS + 1);
    assert!(
        proposals
            .iter()
            .all(|p| p.status == bello_server::state::ProposalStatus::Cancelled)
    );
    let last = proposals.last().unwrap();
    assert_eq!((last.reference, last.proposer_flag), (r, Flag::Recovery));
    assert_eq!(
        proposals
            .iter()
            .filter(|p| p.proposer_flag == Flag::Admin)
            .count(),
        KEPT_RESOLVED_PROPOSALS
    );
}
