//! Fail-closed Auth gate for workforce mutations.
//!
//! The loopback bearer token only admits the TCP caller. It is not Arcum
//! Auth. Mutations need the workforce audience and a live
//! `workforce_authorize` decision. A catalogue audience is denied.
use horizon_auth::{Client, Denial, Proofs, WorkforceAction};
use horizon_core::{
    catalogue::Name,
    planes::{catalogue_audience_on_plane, DeploymentPlanes},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GateError {
    Audience,
    Auth,
    Expired,
}

pub struct MutationTicket<'a> {
    pub audience: &'a str,
    pub action: WorkforceAction,
    pub digest: [u8; 32],
    pub principal: &'a Name,
    pub tenant: &'a Name,
    pub token: &'a str,
    pub introspect: &'a str,
    pub authorize: &'a str,
}

pub fn screen_audience(audience: &str, planes: &DeploymentPlanes) -> Result<(), GateError> {
    if audience != planes.workforce.auth_audience {
        return Err(GateError::Audience);
    }
    if catalogue_audience_on_plane(audience, planes).is_ok() {
        return Err(GateError::Audience);
    }
    Ok(())
}

pub fn authorize_mutation(client: &Client, ticket: &MutationTicket<'_>) -> Result<(), GateError> {
    screen_audience(ticket.audience, &DeploymentPlanes::era_lab())?;
    if ticket.digest == [0; 32] || ticket.introspect.is_empty() || ticket.authorize.is_empty() {
        return Err(GateError::Auth);
    }
    let decision = client
        .workforce_authorize(
            ticket.token,
            ticket.principal,
            ticket.tenant,
            (ticket.action, ticket.digest),
            Proofs {
                introspect: Some(ticket.introspect),
                authorize: Some(ticket.authorize),
            },
        )
        .map_err(auth_error)?;
    if decision.is_unexpired() {
        Ok(())
    } else {
        Err(GateError::Expired)
    }
}

fn auth_error(denial: Denial) -> GateError {
    match denial {
        Denial::Expired => GateError::Expired,
        _ => GateError::Auth,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_audience_cannot_authorize_workforce() {
        let planes = DeploymentPlanes::era_lab();
        assert!(screen_audience(&planes.workforce.auth_audience, &planes).is_ok());
        assert_eq!(
            screen_audience(&planes.catalogue.auth_audience, &planes),
            Err(GateError::Audience)
        );
    }

    #[test]
    fn missing_proofs_do_not_become_permission() {
        let planes = DeploymentPlanes::era_lab();
        let client = Client::new(
            "https://auth.arcum.local",
            &planes.workforce.auth_audience,
            Name::parse("arcum.local").unwrap(),
        )
        .unwrap();
        let principal = Name::parse("zero-portal").unwrap();
        let tenant = Name::parse("owner").unwrap();
        let ticket = MutationTicket {
            audience: &planes.workforce.auth_audience,
            action: WorkforceAction::Assign,
            digest: [1; 32],
            principal: &principal,
            tenant: &tenant,
            token: "token-token-token",
            introspect: "",
            authorize: "proof-proof-proof",
        };
        assert_eq!(authorize_mutation(&client, &ticket), Err(GateError::Auth));
    }
}
