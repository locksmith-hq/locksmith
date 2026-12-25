//! What a caller holds beyond their built-in role, and the most their token lets them use.
//!
//! A member may hold one more role (`member_roles`, migration 0139). What it holds comes from the installed
//! [`RoleSource`], as permission keys; this module decides which of them count: a key nothing defines and a permission
//! that is not [`Holder::Grantable`] give nothing, whatever the source answers. The open build has no source, so nobody
//! holds more than their built-in role.
//!
//! A token never gives anything. One that carries a limit (an app connected to the hub MCP) narrows what its user
//! holds: a call may do what the user may do now and the token allows.

use std::collections::BTreeSet;
use std::sync::Arc;

use sqlx_postgres::PgConnection;
use uuid::Uuid;

use super::{Holder, Permission, Spec};
use crate::auth::OrgRole;
use crate::db::sql;
use crate::problem::ApiError;
use crate::project_access::AccessFuture;

/// A permission another build adds to the list, as a `static` there: `Permission::Registered(&MINE)`.
#[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Registered {
    /// Its place in a [`PermissionSet`], unique among the registered ones and below 64.
    slot: u8,
    spec: Spec,
}

impl Registered {
    pub const fn new(slot: u8, spec: Spec) -> Self {
        assert!(slot < 64, "a registered permission's slot is below 64");
        Self { slot, spec }
    }

    pub const fn spec(&self) -> Spec {
        self.spec
    }
}

/// A set of permissions.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct PermissionSet(u128);

impl PermissionSet {
    pub const EMPTY: Self = Self(0);

    /// `permissions` and all they include.
    pub fn of(permissions: impl IntoIterator<Item = Permission>) -> Self {
        let mut set = Self::EMPTY;
        let mut todo: Vec<Permission> = permissions.into_iter().collect();
        while let Some(p) = todo.pop() {
            if !set.contains(p) {
                set.0 |= p.bit();
                todo.extend(p.spec().includes);
            }
        }
        set
    }

    pub fn contains(self, permission: Permission) -> bool {
        self.0 & permission.bit() != 0
    }

    pub fn contains_all(self, other: Self) -> bool {
        other.0 & !self.0 == 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl std::fmt::Debug for PermissionSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PermissionSet({:#x})", self.0)
    }
}

impl Permission {
    /// Its bit in a [`PermissionSet`]: the first half is this repository's list, the second the registered ones.
    fn bit(self) -> u128 {
        let place = match self {
            Self::Registered(r) => 64 + usize::from(r.slot),
            // `ALL` holds every other one (a test checks it); an unlisted one would match nothing.
            _ => match Self::ALL.iter().position(|p| *p == self) {
                Some(place) => place,
                None => return 0,
            },
        };
        1 << place
    }
}

/// The API key a request came with, or the trust through which its service account signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyInUse {
    /// The key's id, or the trust's.
    pub id: Uuid,
    /// It works in every project its owner opens; otherwise only in the ones listed for it (`api_key_projects`, or
    /// `service_account_projects` for a service account).
    pub all_projects: bool,
    /// The service account it acts as. `None`: it acts as a user, whom the binding names.
    pub service_account: Option<Uuid>,
}

/// What a caller holds beyond their built-in role, and their token's limit. The default is neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Held {
    /// From the user's role in `member_roles`. Counts for a member only.
    extra: PermissionSet,
    /// The most the token lets its user use. `None`: the token does not limit.
    limit: Option<PermissionSet>,
    /// The API key the request came with, if it came with one.
    key: Option<KeyInUse>,
}

impl Held {
    /// No more than the built-in role, and no limit.
    pub const NONE: Self = Self {
        extra: PermissionSet::EMPTY,
        limit: None,
        key: None,
    };

    /// The grantable ones of `permissions`, and what they include.
    pub fn extra(permissions: impl IntoIterator<Item = Permission>) -> Self {
        Self {
            extra: PermissionSet::of(
                permissions
                    .into_iter()
                    .filter(|p| p.spec().holder == Holder::Grantable),
            ),
            ..Self::NONE
        }
    }

    /// The same, used through a token that allows only `limit`.
    pub fn limited_to(self, limit: PermissionSet) -> Self {
        Self {
            limit: Some(limit),
            ..self
        }
    }

    /// The same, used with an API key.
    pub fn through(self, key: KeyInUse) -> Self {
        Self {
            key: Some(key),
            ..self
        }
    }

    /// The API key the request came with, if it came with one.
    pub fn key(&self) -> Option<KeyInUse> {
        self.key
    }

    /// The service account that makes the request. It is no user and has no role: it holds what its access gives, and
    /// nothing else ([`Self::service_holds`]).
    pub fn service_account(&self) -> Option<Uuid> {
        self.key.and_then(|k| k.service_account)
    }

    /// Whether the caller is a service account whose access holds `permission`. Without a limit it holds nothing.
    pub fn service_holds(&self, permission: Permission) -> bool {
        self.service_account().is_some() && self.limit.is_some_and(|l| l.contains(permission))
    }

    /// Whether the user holds `permission` with the built-in `role`, whatever their token allows.
    pub fn user_holds(&self, role: Option<OrgRole>, permission: Permission) -> bool {
        role.is_some_and(|r| {
            permission.granted_to(r) || (r == OrgRole::Member && self.extra.contains(permission))
        })
    }

    /// Whether everything `other`'s role adds is also in this one.
    pub fn covers(&self, other: &Self) -> bool {
        self.extra.contains_all(other.extra)
    }

    /// Whether the token allows `permission`.
    pub fn allows(&self, permission: Permission) -> bool {
        self.limit.is_none_or(|l| l.contains(permission))
    }
}

/// Where the roles of `member_roles` come from: another build's own, with the permissions it adds.
pub trait RoleSource: Send + Sync {
    /// The permissions this build adds to [`Permission::ALL`].
    fn permissions(&self) -> &'static [Permission] {
        &[]
    }

    /// The permission keys role `role_id` holds; none for a role that does not exist or is switched off. Runs in a
    /// transaction bound to the workspace.
    fn keys<'a>(&'a self, c: &'a mut PgConnection, role_id: Uuid) -> AccessFuture<'a, Vec<String>>;
}

/// The open build: no roles but the built-in ones.
#[derive(Debug, Default)]
pub struct BuiltInRoles;

impl RoleSource for BuiltInRoles {
    fn keys<'a>(&'a self, _: &'a mut PgConnection, _: Uuid) -> AccessFuture<'a, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// The installed source and the whole list of permissions.
#[derive(Clone)]
pub struct Roles {
    source: Arc<dyn RoleSource>,
}

impl Default for Roles {
    fn default() -> Self {
        Self {
            source: Arc::new(BuiltInRoles),
        }
    }
}

impl Roles {
    /// # Panics
    /// When two permissions share a key or a slot, or one a role may hold includes one it may not. That stops the
    /// server from starting: a role holding the first would hold the other.
    pub fn new(source: Arc<dyn RoleSource>) -> Self {
        let roles = Self { source };
        let (mut keys, mut bits) = (BTreeSet::new(), 0);
        for p in roles.permissions() {
            assert!(keys.insert(p.key()), "two permissions named {}", p.key());
            assert!(bits & p.bit() == 0, "{} shares its slot", p.key());
            bits |= p.bit();
            if p.spec().holder == Holder::Grantable {
                let mut included = p.spec().includes.to_vec();
                while let Some(i) = included.pop() {
                    assert!(
                        i.spec().holder == Holder::Grantable,
                        "{} includes {}, which no role may hold",
                        p.key(),
                        i.key()
                    );
                    included.extend(i.spec().includes);
                }
            }
        }
        roles
    }

    /// Every permission: this repository's, then the ones the source adds.
    pub fn permissions(&self) -> impl Iterator<Item = Permission> + use<> {
        Permission::ALL
            .into_iter()
            .chain(self.source.permissions().iter().copied())
    }

    /// The permission a key names. An unknown key names none, and so gives nothing.
    pub fn parse(&self, key: &str) -> Option<Permission> {
        self.permissions().find(|p| p.key() == key)
    }

    /// What `user`'s role in `member_roles` gives them now, in a transaction bound to the workspace. Nothing for an
    /// owner or admin, or a role that ended.
    pub async fn held(
        &self,
        c: &mut PgConnection,
        org_id: Uuid,
        user: Uuid,
    ) -> Result<Held, ApiError> {
        let role: Option<Uuid> = sql::query_scalar(
            "SELECT r.role_id FROM member_roles r \
             JOIN memberships m ON m.org_id = r.org_id AND m.user_id = r.user_id AND m.role = 'member' \
             WHERE r.org_id = $1 AND r.user_id = $2 AND (r.ends_at IS NULL OR r.ends_at > now())",
        )
        .bind(org_id)
        .bind(user)
        .fetch_optional(&mut *c)
        .await?;
        let Some(role) = role else {
            return Ok(Held::NONE);
        };
        let keys = self.source.keys(c, role).await?;
        Ok(Held::extra(keys.iter().filter_map(|k| self.parse(k))))
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Area, grantable, reserved};
    use super::*;

    static VIEW: Registered =
        Registered::new(0, grantable("things.view", Area("things"), "see things"));
    static MANAGE: Registered = Registered::new(
        1,
        grantable("things.manage", Area("things"), "change things")
            .with(&[Permission::Registered(&VIEW)]),
    );
    static KEEP: Registered =
        Registered::new(63, reserved("things.keep", Area("things"), "keep things"));

    struct Source(&'static [Permission]);
    impl RoleSource for Source {
        fn permissions(&self) -> &'static [Permission] {
            self.0
        }
        fn keys<'a>(&'a self, _: &'a mut PgConnection, _: Uuid) -> AccessFuture<'a, Vec<String>> {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    const ADDED: &[Permission] = &[
        Permission::Registered(&VIEW),
        Permission::Registered(&MANAGE),
        Permission::Registered(&KEEP),
    ];

    #[test]
    fn every_permission_has_its_own_bit() {
        let roles = Roles::new(Arc::new(Source(ADDED)));
        for p in roles.permissions() {
            let only = PermissionSet(p.bit());
            for q in roles.permissions() {
                assert_eq!(only.contains(q), p == q, "{} {}", p.key(), q.key());
            }
            assert_eq!(roles.parse(p.key()), Some(p));
        }
        assert_eq!(roles.parse("things.unknown"), None);
        assert_eq!(Roles::default().parse("things.view"), None);
    }

    #[test]
    #[should_panic(expected = "two permissions named audit.view")]
    fn a_key_used_twice_stops_the_server() {
        static AGAIN: Registered = Registered::new(5, grantable("audit.view", Area("audit"), "x"));
        const TWICE: &[Permission] = &[Permission::Registered(&AGAIN)];
        Roles::new(Arc::new(Source(TWICE)));
    }

    #[test]
    #[should_panic(expected = "things.again shares its slot")]
    fn a_slot_used_twice_stops_the_server() {
        static AGAIN: Registered =
            Registered::new(0, grantable("things.again", Area("things"), "x"));
        const TWICE: &[Permission] = &[
            Permission::Registered(&VIEW),
            Permission::Registered(&AGAIN),
        ];
        Roles::new(Arc::new(Source(TWICE)));
    }

    #[test]
    #[should_panic(expected = "things.outer includes projects.all, which no role may hold")]
    fn a_reserved_permission_behind_a_grantable_one_stops_the_server() {
        static INNER: Registered = Registered::new(
            6,
            grantable("things.inner", Area("things"), "x").with(&[Permission::ProjectsAll]),
        );
        static OUTER: Registered = Registered::new(
            7,
            grantable("things.outer", Area("things"), "x").with(&[Permission::Registered(&INNER)]),
        );
        const ADDS: &[Permission] = &[Permission::Registered(&OUTER)];
        Roles::new(Arc::new(Source(ADDS)));
    }

    #[test]
    fn a_role_gives_a_member_its_grantable_permissions_and_what_they_include() {
        let member = Some(OrgRole::Member);
        for p in Permission::ALL.into_iter().chain(ADDED.iter().copied()) {
            let held = Held::extra([p]);
            let grantable = p.spec().holder == Holder::Grantable;
            assert_eq!(held.user_holds(member, p), grantable, "{}", p.key());
            for q in Permission::ALL.into_iter().chain(ADDED.iter().copied()) {
                let included = grantable && (q == p || p.spec().includes.contains(&q));
                assert_eq!(
                    held.user_holds(member, q),
                    included,
                    "{} {}",
                    p.key(),
                    q.key()
                );
                // It never adds to an admin, and never stands in for a membership.
                assert_eq!(
                    held.user_holds(Some(OrgRole::Admin), q),
                    q.granted_to(OrgRole::Admin)
                );
                assert!(!held.user_holds(None, q));
            }
        }
    }

    #[test]
    fn a_limit_allows_only_what_it_names() {
        let limited = Held::NONE.limited_to(PermissionSet::of([Permission::AgentsStop]));
        for p in Permission::ALL {
            assert!(Held::NONE.allows(p));
            assert_eq!(
                limited.allows(p),
                matches!(p, Permission::AgentsStop | Permission::AgentsView)
            );
        }
        let nothing = Held::NONE.limited_to(PermissionSet::EMPTY);
        assert!(Permission::ALL.iter().all(|p| !nothing.allows(*p)));
    }
}
