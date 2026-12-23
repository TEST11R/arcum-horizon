//! The read-only Rust catalogue panel document.
//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
use super::{auth_error, check_named_proofs, gated_named, named_read_ids};
use crate::{Catalogue, NamedCatalogueRead, ReadError};
use horizon_auth::Proofs;
use horizon_core::catalogue::{Name, NamedServices};
use horizon_store::panel_services::{PanelService, ServiceStatus};
use std::fmt::Write;

pub struct PanelDocument(String);

impl PanelDocument {
    /// The authenticated HTTP adapter must send these alongside the document.
    pub const HEADERS: [(&'static str, &'static str); 4] = [
        ("Content-Type", "text/html; charset=utf-8"),
        ("Cache-Control", "no-store"),
        (
            "Content-Security-Policy",
            "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        ),
        ("X-Content-Type-Options", "nosniff"),
    ];

    pub fn as_html(&self) -> &str {
        &self.0
    }
}

impl Catalogue {
    /// Authorize every exact service and keep the same permits live through
    /// native SSDB reads and through document rendering. No enumeration, raw
    /// manifest, network listener, or authority-changing operation.
    pub fn read_named_panel(
        &self,
        token: &str,
        principal: &Name,
        requests: &[NamedCatalogueRead<'_>],
    ) -> Result<PanelDocument, ReadError> {
        if !(1..=horizon_core::catalogue::MAX_NAMED_SERVICES).contains(&requests.len()) {
            return Err(ReadError::Denied);
        }
        let keys: Vec<_> = requests.iter().map(|item| item.key).collect();
        let selection = NamedServices::new(&keys).map_err(|_| ReadError::Denied)?;
        check_named_proofs(requests)?;
        gated_named(
            &self.tenant,
            &selection,
            |i, key| {
                self.auth
                    .catalogue_read(
                        token,
                        principal,
                        key,
                        Proofs {
                            introspect: requests[i].proofs.introspect,
                            authorize: requests[i].proofs.authorize,
                        },
                    )
                    .map_err(auth_error)
            },
            |permit| permit.is_unexpired(),
            |allowed| {
                let views = self
                    .store
                    .read_panel_services_while(
                        &selection,
                        &named_read_ids(requests.len())?,
                        allowed,
                    )
                    .map_err(|_| ReadError::Unavailable)?;
                Ok(render(&views))
            },
        )
    }
}

fn escaped(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
}

fn render(rows: &[PanelService]) -> PanelDocument {
    let mut out = String::from(concat!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
        "<title>Arcum Horizon service status</title><main><h1>Service status</h1>",
        "<p>Only the services selected for this request are shown.</p>",
        "<table><caption>Selected services</caption><thead><tr>",
        "<th scope=\"col\">Service</th><th scope=\"col\">Status</th>",
        "<th scope=\"col\">Revision</th></tr></thead><tbody>"
    ));
    for row in rows {
        out.push_str("<tr><th scope=\"row\">");
        escaped(&mut out, row.requested_name.as_str());
        out.push_str("</th>");
        match row.status {
            ServiceStatus::Current { revision } => {
                write!(out, "<td>Current</td><td>{revision}</td>").unwrap();
            }
            ServiceStatus::NotAvailable => out.push_str("<td>Not available</td><td>—</td>"),
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></main></html>");
    PanelDocument(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closes_the_view_without_disclosing_absent_metadata() {
        let view = render(&[
            PanelService {
                requested_name: Name::parse("example-a").unwrap(),
                status: ServiceStatus::Current { revision: 12 },
            },
            PanelService {
                requested_name: Name::parse("example-b").unwrap(),
                status: ServiceStatus::NotAvailable,
            },
        ]);
        let html = view.as_html();
        assert!(html.contains("example-a</th><td>Current</td><td>12</td>"));
        assert!(html.contains("example-b</th><td>Not available</td><td>—</td>"));
        assert!(!html.contains("<script"));
        assert!(PanelDocument::HEADERS.contains(&("Cache-Control", "no-store")));
    }

    #[test]
    fn escapes_dynamic_text() {
        let mut out = String::new();
        escaped(&mut out, "<>&'\"");
        assert_eq!(out, "&lt;&gt;&amp;&#39;&quot;");
    }
}

/// Respond on the existing authenticated catalogue path; the server supplies
/// request credentials/proofs used by Catalogue and must not mint them here.
/// The original landing path and the explicit services path have identical
/// authority requirements. Portal headers alone are not a catalogue grant.
pub fn respond_to_named_panel(
    catalogue: &Catalogue,
    request: &http::Request<()>,
    authorization: Option<(&str, &Name, &[NamedCatalogueRead<'_>])>,
) -> http::Response<String> {
    named_panel_response(request, authorization.is_some(), || {
        let (token, principal, requested) = authorization.ok_or(ReadError::Denied)?;
        catalogue.read_named_panel(token, principal, requested)
    })
}

fn named_panel_response(
    request: &http::Request<()>,
    has_credentials: bool,
    read: impl FnOnce() -> Result<PanelDocument, ReadError>,
) -> http::Response<String> {
    use http::{header, Method, Response, StatusCode};
    let bare = |status, message: &str| {
        let mut response = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
        if status == StatusCode::METHOD_NOT_ALLOWED {
            response = response.header(header::ALLOW, "GET");
        }
        response.body(message.to_owned()).expect("static response")
    };
    let uri = request.uri();
    if !matches!(uri.path(), "/horizon" | "/horizon/services") {
        return bare(StatusCode::NOT_FOUND, "Not found");
    }
    if uri.query().is_some() || uri.scheme().is_some() || uri.authority().is_some() {
        return bare(StatusCode::BAD_REQUEST, "Invalid panel request");
    }
    if request.method() != Method::GET {
        return bare(StatusCode::METHOD_NOT_ALLOWED, "Read-only panel");
    }
    if request.headers().contains_key(header::TRANSFER_ENCODING)
        || request
            .headers()
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .count()
            > 1
        || request
            .headers()
            .get(header::CONTENT_LENGTH)
            .is_some_and(|h| h.as_bytes() != b"0")
    {
        return bare(StatusCode::BAD_REQUEST, "Invalid panel request");
    }
    if !has_credentials {
        return bare(StatusCode::UNAUTHORIZED, "Sign-in required");
    }
    match read() {
        Ok(document) => {
            let mut response = Response::builder().status(StatusCode::OK);
            for (name, value) in PanelDocument::HEADERS {
                response = response.header(name, value);
            }
            response.body(document.0).expect("static response headers")
        }
        Err(ReadError::Denied) => bare(StatusCode::FORBIDDEN, "Panel access denied"),
        Err(ReadError::Unavailable) => {
            bare(StatusCode::SERVICE_UNAVAILABLE, "Catalogue unavailable")
        }
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;
    use http::{header, Request, StatusCode};

    fn request(method: &str, uri: &str) -> Request<()> {
        Request::builder().method(method).uri(uri).body(()).unwrap()
    }

    #[test]
    fn wrong_path_method_target_or_body_never_reaches_the_catalogue() {
        for (method, path, status) in [
            ("GET", "/horizon/services/", 404),
            ("POST", "/horizon/services", 405),
            ("POST", "/horizon", 405),
            ("GET", "/horizon/", 404),
            ("GET", "/horizon?tenant=another", 400),
            ("GET", "/horizon/services?tenant=another", 400),
            ("GET", "https://other.example/horizon/services", 400),
        ] {
            let response = named_panel_response(&request(method, path), true, || {
                panic!("invalid request queried storage")
            });
            assert_eq!(response.status().as_u16(), status);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        }
        let mut req = request("GET", "/horizon/services");
        req.headers_mut()
            .insert(header::CONTENT_LENGTH, http::HeaderValue::from_static("1"));
        assert_eq!(
            named_panel_response(&req, true, || panic!("body queried storage")).status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn legacy_landing_has_exactly_the_same_scoped_gate() {
        let mut landing = request("GET", "/horizon");
        landing.headers_mut().insert(
            header::AUTHORIZATION,
            http::HeaderValue::from_static("Bearer synthetic-visitor"),
        );
        let absent_scope = named_panel_response(&landing, false, || {
            panic!("portal bearer alone reached catalogue")
        });
        assert_eq!(absent_scope.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(absent_scope.body(), "Sign-in required");
        assert_eq!(absent_scope.headers()[header::CACHE_CONTROL], "no-store");

        let denial = named_panel_response(&landing, true, || Err(ReadError::Denied));
        assert_eq!(denial.status(), StatusCode::FORBIDDEN);
        assert_eq!(denial.body(), "Panel access denied");

        let render_view = || {
            Ok(render(&[PanelService {
                requested_name: Name::parse("fixture-service").unwrap(),
                status: ServiceStatus::Current { revision: 1 },
            }]))
        };
        let legacy = named_panel_response(&landing, true, render_view);
        let explicit =
            named_panel_response(&request("GET", "/horizon/services"), true, render_view);
        assert_eq!(legacy.status(), StatusCode::OK);
        assert_eq!(legacy.headers(), explicit.headers());
        assert_eq!(legacy.body(), explicit.body());
    }

    #[test]
    fn anonymous_requests_never_read() {
        let req = request("GET", "/horizon/services");
        assert_eq!(
            named_panel_response(&req, false, || panic!("anonymous read")).status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn propagates_denial_and_outage_without_data() {
        let req = request("GET", "/horizon/services");
        for (error, status) in [(ReadError::Denied, 403), (ReadError::Unavailable, 503)] {
            let response = named_panel_response(&req, true, || Err(error));
            assert_eq!(response.status().as_u16(), status);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert!(!response.body().contains("<table>"));
        }
    }

    #[test]
    fn late_permit_expiry_discards_rendered_panel_before_http_reply() {
        use horizon_core::catalogue::{AppKey, ServiceKey, ZoneKey};
        use std::cell::Cell;

        let n = |value| Name::parse(value).unwrap();
        let app = AppKey {
            zone: ZoneKey {
                tenant: n("fixture-tenant"),
                zone: n("fixture-zone"),
            },
            app: n("fixture-app"),
            deployment: n("fixture-deployment"),
        };
        let a = ServiceKey {
            app: app.clone(),
            service: n("fixture-current"),
        };
        let b = ServiceKey {
            app: app.clone(),
            service: n("fixture-missing"),
        };
        let selection = NamedServices::new(&[&a, &b]).unwrap();
        let req = request("GET", "/horizon");

        for expires_during_render in [false, true] {
            let active = Cell::new(true);
            let response = named_panel_response(&req, true, || {
                gated_named(
                    &app.zone.tenant,
                    &selection,
                    |index, service| {
                        assert_eq!(service, selection.keys()[index]);
                        Ok(index)
                    },
                    |index| *index == 0 || active.get(),
                    |allowed| {
                        assert!(allowed());
                        let document = render(&[
                            PanelService {
                                requested_name: a.service.clone(),
                                status: ServiceStatus::Current { revision: 42 },
                            },
                            PanelService {
                                requested_name: b.service.clone(),
                                status: ServiceStatus::NotAvailable,
                            },
                        ]);
                        // The renderer finished but the document has not been
                        // placed into an HTTP response yet.
                        if expires_during_render {
                            active.set(false);
                        }
                        Ok(document)
                    },
                )
            });

            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            if expires_during_render {
                assert_eq!(response.status(), StatusCode::FORBIDDEN);
                assert_eq!(response.body(), "Panel access denied");
                assert_eq!(
                    response.headers()[header::CONTENT_TYPE],
                    "text/plain; charset=utf-8"
                );
            } else {
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(
                    response.headers()[header::CONTENT_SECURITY_POLICY],
                    "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
                );
                let body = response.body();
                assert!(body.contains("fixture-current</th><td>Current</td><td>42</td>"));
                assert!(body.contains("fixture-missing</th><td>Not available</td><td>—</td>"));
                assert!(!body.contains("fixture-deployment"));
            }
        }
    }

    #[test]
    fn successful_reply_is_html_and_cannot_be_cached_or_embedded() {
        let req = request("GET", "/horizon/services");
        let response = named_panel_response(&req, true, || Ok(render(&[])));
        assert_eq!(response.status(), StatusCode::OK);
        for (name, value) in PanelDocument::HEADERS {
            assert_eq!(response.headers()[name], value);
        }
        assert!(response
            .body()
            .contains("<caption>Selected services</caption>"));
    }
}
