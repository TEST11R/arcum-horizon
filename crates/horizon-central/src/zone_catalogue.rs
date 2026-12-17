//! Read the catalogue slice for an independently enumerated app inventory.
//! This is an observation, not an inventory source or cross-Rack transaction.
use horizon_core::catalogue::{AppKey, Name};
use horizon_store::{membership::AppCatalogue, Error, Store};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_APPS: usize = 4096;
pub type NativeId = [u8; 16];

#[derive(Clone, Copy)]
pub struct ObservationIds {
    pub read: NativeId,
    pub confirm: NativeId,
}

/// Real, revision-checked SSDB observations for the owner-selected app set.
pub struct CatalogueEvidence<'a> {
    source: &'a Store,
    tenant: Name,
    apps: BTreeMap<AppKey, AppCatalogue>,
    used: BTreeSet<NativeId>,
}

impl<'a> CatalogueEvidence<'a> {
    pub fn collect(
        source: &'a Store,
        tenant: &Name,
        inventory: &BTreeMap<AppKey, ObservationIds>,
        allowed: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        if !source.membership_scope_matches(tenant) {
            return Err(Error::Scope);
        }
        let used = validate_inventory(tenant, inventory)?;
        if !allowed() {
            return Err(Error::Rejected);
        }
        let mut apps = BTreeMap::new();
        for (app, ids) in inventory {
            apps.insert(
                app.clone(),
                source.observe_app_catalogue_while(ids.read, app, allowed)?,
            );
        }
        // Close the observation windows in reverse order. This checks native
        // row versions and manifest equality; it is not a lease on either.
        for (app, ids) in inventory.iter().rev() {
            let expected = apps.get(app).ok_or(Error::UnexpectedReply)?;
            source.confirm_app_catalogue_while(ids.confirm, expected, allowed)?;
        }
        if !allowed() {
            return Err(Error::Rejected);
        }
        Ok(Self {
            source,
            tenant: tenant.clone(),
            apps,
            used,
        })
    }

    pub fn tenant(&self) -> &Name {
        &self.tenant
    }

    pub fn apps(&self) -> impl Iterator<Item = (&AppKey, &AppCatalogue)> {
        self.apps.iter()
    }

    pub(crate) fn observation_ids(&self) -> impl Iterator<Item = NativeId> + '_ {
        self.used.iter().copied()
    }

    pub(crate) fn validate_publication_plan(
        &self,
        source: &Store,
        publish: NativeId,
        before: &BTreeMap<AppKey, NativeId>,
        after: &BTreeMap<AppKey, NativeId>,
    ) -> Result<(), Error> {
        if !std::ptr::eq(self.source, source) {
            return Err(Error::Scope);
        }
        validate_plan(self.apps.keys(), publish, before, after, &self.used)
    }

    /// Re-observe the exact captured app set with new IDs. No lookup can
    /// switch native sessions or silently substitute a second catalogue.
    pub fn confirm(
        &self,
        expected_source: &Store,
        ids: &BTreeMap<AppKey, NativeId>,
        allowed: &dyn Fn() -> bool,
    ) -> Result<(), Error> {
        if !std::ptr::eq(self.source, expected_source) {
            return Err(Error::Scope);
        }
        if !ids.keys().eq(self.apps.keys()) || !allowed() {
            return Err(Error::Rejected);
        }
        validate_unique(ids.values().copied(), &self.used)?;
        for (app, evidence) in self.apps.iter().rev() {
            let id = *ids.get(app).ok_or(Error::Rejected)?;
            self.source
                .confirm_app_catalogue_while(id, evidence, allowed)?;
        }
        if !allowed() {
            return Err(Error::Rejected);
        }
        Ok(())
    }
}

fn validate_inventory(
    tenant: &Name,
    inventory: &BTreeMap<AppKey, ObservationIds>,
) -> Result<BTreeSet<NativeId>, Error> {
    if inventory.len() > MAX_APPS {
        return Err(Error::Rejected);
    }
    if inventory.keys().any(|app| &app.zone.tenant != tenant) {
        return Err(Error::Scope);
    }
    validate_unique(
        inventory.values().flat_map(|ids| [ids.read, ids.confirm]),
        &BTreeSet::new(),
    )
}

fn validate_plan<'a>(
    expected: impl Iterator<Item = &'a AppKey> + Clone,
    publish: NativeId,
    before: &BTreeMap<AppKey, NativeId>,
    after: &BTreeMap<AppKey, NativeId>,
    previous: &BTreeSet<NativeId>,
) -> Result<(), Error> {
    if !expected.clone().eq(before.keys()) || !expected.eq(after.keys()) {
        return Err(Error::Rejected);
    }
    validate_unique(
        std::iter::once(publish)
            .chain(before.values().copied())
            .chain(after.values().copied()),
        previous,
    )?;
    Ok(())
}

fn validate_unique(
    ids: impl Iterator<Item = NativeId>,
    previous: &BTreeSet<NativeId>,
) -> Result<BTreeSet<NativeId>, Error> {
    let mut unique = BTreeSet::new();
    for id in ids {
        if id == [0; 16] || previous.contains(&id) || !unique.insert(id) {
            return Err(Error::Rejected);
        }
    }
    Ok(unique)
}

#[cfg(test)]
mod tests {
    use super::*;
    use horizon_core::catalogue::ZoneKey;

    fn app(tenant: &str, label: &str) -> AppKey {
        let name = |v| Name::parse(v).unwrap();
        AppKey {
            zone: ZoneKey {
                tenant: name(tenant),
                zone: name("eu"),
            },
            app: name(label),
            deployment: name("native"),
        }
    }

    #[test]
    fn confirmation_plans_cover_every_app_and_cannot_replay_the_other_side() {
        let first = app("owner", "shop");
        let expected = [first.clone()];
        let before = BTreeMap::from([(first.clone(), [2; 16])]);
        let after = BTreeMap::from([(first, [3; 16])]);
        let prior = [[1; 16]].into_iter().collect();
        assert_eq!(
            validate_plan(expected.iter(), [4; 16], &before, &after, &prior),
            Ok(())
        );
        assert_eq!(
            validate_plan(expected.iter(), [4; 16], &before, &before, &prior),
            Err(Error::Rejected)
        );
        assert_eq!(
            validate_plan(expected.iter(), [3; 16], &before, &after, &prior),
            Err(Error::Rejected)
        );
        assert_eq!(
            validate_plan(expected.iter(), [1; 16], &before, &after, &prior),
            Err(Error::Rejected)
        );
        assert_eq!(
            validate_plan(expected.iter(), [4; 16], &before, &BTreeMap::new(), &prior),
            Err(Error::Rejected)
        );
    }

    #[test]
    fn preflight_rejects_foreign_apps_and_reused_match_ids() {
        let first = app("owner", "shop");
        let tenant = &first.zone.tenant;
        let mut inventory = BTreeMap::new();
        inventory.insert(
            first.clone(),
            ObservationIds {
                read: [1; 16],
                confirm: [2; 16],
            },
        );
        assert_eq!(validate_inventory(tenant, &inventory).unwrap().len(), 2);
        let second = app("owner", "notes");
        inventory.insert(
            second.clone(),
            ObservationIds {
                read: [3; 16],
                confirm: [1; 16],
            },
        );
        assert_eq!(validate_inventory(tenant, &inventory), Err(Error::Rejected));
        inventory.remove(&second);
        inventory.insert(
            app("foreign", "notes"),
            ObservationIds {
                read: [3; 16],
                confirm: [4; 16],
            },
        );
        assert_eq!(validate_inventory(tenant, &inventory), Err(Error::Scope));
        let used = [[3; 16], [4; 16]].into_iter().collect();
        assert_eq!(
            validate_unique([[2; 16], [3; 16]].into_iter(), &used),
            Err(Error::Rejected)
        );
    }
}
