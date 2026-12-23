//! HZ-335 control-plane isolation.
//!
//! Catalogue reads and workforce admission may share a zone. They must not
//! share an Auth audience, an SSDB application name, or a socket name.
//! Constructing this value grants nothing: it is not a token, a lease, a
//! route, or proof that either service is running.
use crate::catalogue::{AppKey, Name};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plane {
    Catalogue,
    Workforce,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlaneError {
    InvalidName,
    Audience,
    SharedAudience,
    SharedSsdbApplication,
    SharedSocketName,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlaneBinding {
    pub plane: Plane,
    pub auth_audience: String,
    pub ssdb_application: Name,
    /// Socket file name only. Not a filesystem path and not permission to open it.
    pub socket_name: Name,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeploymentPlanes {
    pub app: AppKey,
    pub catalogue: PlaneBinding,
    pub workforce: PlaneBinding,
}

fn audience_ok(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty() || rest.len() > 256 {
        return false;
    }
    if rest.contains('@')
        || rest.contains('*')
        || rest.contains('#')
        || rest.contains('?')
        || rest.contains('\\')
        || rest.ends_with('/')
        || rest.contains("//")
    {
        return false;
    }
    rest.bytes().all(|b| b.is_ascii_graphic() && b != b' ')
}

/// Equal audiences alias. A path-prefix also aliases (`/catalogue` covers
/// `/catalogue/read`). `catalogue` does not cover `catalogue2`.
fn audience_aliases(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    left.strip_prefix(right)
        .is_some_and(|rest| rest.starts_with('/'))
        || right
            .strip_prefix(left)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl DeploymentPlanes {
    pub fn try_new(
        app: AppKey,
        catalogue_audience: &str,
        catalogue_ssdb: &str,
        catalogue_socket: &str,
        workforce_audience: &str,
        workforce_ssdb: &str,
        workforce_socket: &str,
    ) -> Result<Self, PlaneError> {
        if !audience_ok(catalogue_audience) || !audience_ok(workforce_audience) {
            return Err(PlaneError::Audience);
        }
        if audience_aliases(catalogue_audience, workforce_audience) {
            return Err(PlaneError::SharedAudience);
        }
        let catalogue_ssdb = Name::parse(catalogue_ssdb).map_err(|_| PlaneError::InvalidName)?;
        let workforce_ssdb = Name::parse(workforce_ssdb).map_err(|_| PlaneError::InvalidName)?;
        if catalogue_ssdb == workforce_ssdb {
            return Err(PlaneError::SharedSsdbApplication);
        }
        let catalogue_socket =
            Name::parse(catalogue_socket).map_err(|_| PlaneError::InvalidName)?;
        let workforce_socket =
            Name::parse(workforce_socket).map_err(|_| PlaneError::InvalidName)?;
        if catalogue_socket == workforce_socket {
            return Err(PlaneError::SharedSocketName);
        }
        Ok(Self {
            app,
            catalogue: PlaneBinding {
                plane: Plane::Catalogue,
                auth_audience: catalogue_audience.to_owned(),
                ssdb_application: catalogue_ssdb,
                socket_name: catalogue_socket,
            },
            workforce: PlaneBinding {
                plane: Plane::Workforce,
                auth_audience: workforce_audience.to_owned(),
                ssdb_application: workforce_ssdb,
                socket_name: workforce_socket,
            },
        })
    }

    /// Labels for the existing loopback lab, not a live Auth or SSDB claim.
    /// The workforce HTTP service still compares a local token file. These
    /// audiences are the required distinct names if that service is later
    /// pointed at Arcum Auth. They are not credentials.
    pub fn era_lab() -> Self {
        let n = |value| Name::parse(value).expect("static lab name");
        Self::try_new(
            AppKey {
                zone: crate::catalogue::ZoneKey {
                    tenant: n("owner"),
                    zone: n("lab"),
                },
                app: n("arcum-zero"),
                deployment: n("era"),
            },
            "https://central.arcum.local/catalogue",
            "horizon-catalogue",
            "catalogue.nsoe.sock",
            "https://central.arcum.local/workforce",
            "horizon-workforce",
            "workforce.nsoe.sock",
        )
        .expect("era lab planes are isolated")
    }
}

/// Central may read only when the configured audience is the catalogue plane
/// of this deployment. A workforce audience is not a catalogue grant.
pub fn catalogue_audience_on_plane(
    audience: &str,
    planes: &DeploymentPlanes,
) -> Result<(), PlaneError> {
    if audience == planes.catalogue.auth_audience {
        Ok(())
    } else {
        Err(PlaneError::SharedAudience)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> AppKey {
        DeploymentPlanes::era_lab().app
    }

    #[test]
    fn era_lab_planes_stay_distinct() {
        let planes = DeploymentPlanes::era_lab();
        assert_eq!(planes.app.zone.tenant.as_str(), "owner");
        assert_eq!(planes.app.zone.zone.as_str(), "lab");
        assert_eq!(planes.app.app.as_str(), "arcum-zero");
        assert_eq!(planes.app.deployment.as_str(), "era");
        assert_ne!(
            planes.catalogue.auth_audience,
            planes.workforce.auth_audience
        );
        assert_ne!(
            planes.catalogue.ssdb_application,
            planes.workforce.ssdb_application
        );
        assert_ne!(planes.catalogue.socket_name, planes.workforce.socket_name);
        assert_eq!(planes.catalogue.plane, Plane::Catalogue);
        assert_eq!(planes.workforce.plane, Plane::Workforce);
        assert!(catalogue_audience_on_plane(&planes.catalogue.auth_audience, &planes).is_ok());
        assert_eq!(
            catalogue_audience_on_plane(&planes.workforce.auth_audience, &planes),
            Err(PlaneError::SharedAudience)
        );
    }

    #[test]
    fn rejects_shared_and_prefixed_audiences() {
        let err = DeploymentPlanes::try_new(
            app(),
            "https://central.arcum.local/catalogue",
            "horizon-catalogue",
            "catalogue.nsoe.sock",
            "https://central.arcum.local/catalogue",
            "horizon-workforce",
            "workforce.nsoe.sock",
        );
        assert_eq!(err, Err(PlaneError::SharedAudience));
        let prefixed = DeploymentPlanes::try_new(
            app(),
            "https://central.arcum.local/catalogue",
            "horizon-catalogue",
            "catalogue.nsoe.sock",
            "https://central.arcum.local/catalogue/read",
            "horizon-workforce",
            "workforce.nsoe.sock",
        );
        assert_eq!(prefixed, Err(PlaneError::SharedAudience));
    }

    #[test]
    fn rejects_insecure_audience_shared_store_and_shared_socket() {
        assert_eq!(
            DeploymentPlanes::try_new(
                app(),
                "http://central.arcum.local/catalogue",
                "horizon-catalogue",
                "catalogue.nsoe.sock",
                "https://central.arcum.local/workforce",
                "horizon-workforce",
                "workforce.nsoe.sock",
            ),
            Err(PlaneError::Audience)
        );
        assert_eq!(
            DeploymentPlanes::try_new(
                app(),
                "https://central.arcum.local/catalogue",
                "horizon-shared",
                "catalogue.nsoe.sock",
                "https://central.arcum.local/workforce",
                "horizon-shared",
                "workforce.nsoe.sock",
            ),
            Err(PlaneError::SharedSsdbApplication)
        );
        assert_eq!(
            DeploymentPlanes::try_new(
                app(),
                "https://central.arcum.local/catalogue",
                "horizon-catalogue",
                "shared.nsoe.sock",
                "https://central.arcum.local/workforce",
                "horizon-workforce",
                "shared.nsoe.sock",
            ),
            Err(PlaneError::SharedSocketName)
        );
        assert_eq!(
            DeploymentPlanes::try_new(
                app(),
                "https://user:secret@central.arcum.local/catalogue",
                "horizon-catalogue",
                "catalogue.nsoe.sock",
                "https://central.arcum.local/workforce",
                "horizon-workforce",
                "workforce.nsoe.sock",
            ),
            Err(PlaneError::Audience)
        );
    }
}
