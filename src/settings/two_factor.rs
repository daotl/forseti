//! `/settings/2fa` — enrol / unlink TOTP, recovery codes, and WebAuthn /
//! passkey credentials. The flow groups multiple Kratos credential methods
//! together so the renderer is bespoke (the shared profile/password renderer
//! doesn't fit).

use askama::Template;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};

use crate::FlowQuery;
use crate::backend::identity::Session;
use crate::flow_view::{
    Flow, InputView, MessageView, ScriptView, translate_inputs, translate_messages,
};
use crate::page_chrome::PageChrome;
use crate::render::render;
use crate::state::AppState;

use super::{SettingsSection, fetch_settings_subpage};

#[derive(Template)]
#[template(path = "settings_2fa.html")]
pub(crate) struct Settings2faTemplate {
    pub(crate) chrome: PageChrome,
    pub(crate) form_action: String,
    pub(crate) form_method: String,
    pub(crate) flow_messages: Vec<MessageView>,
    pub(crate) hidden_defaults: Vec<InputView>,
    pub(crate) totp_nodes: Vec<InputView>,
    /// `data:image/png;base64,…` QR for TOTP enrolment (None when enrolled).
    pub(crate) totp_qr: Option<String>,
    pub(crate) totp_secret: Option<String>,
    pub(crate) totp_enrolled: bool,
    pub(crate) lookup_nodes: Vec<InputView>,
    /// Codes returned by the current settings flow after generation or reveal.
    pub(crate) lookup_codes: Vec<String>,
    pub(crate) lookup_enrolled: bool,
    /// Device factor enrolled but no recovery codes: the lone state where
    /// losing the device means permanent lockout. Drives the warning banner.
    pub(crate) needs_recovery_codes: bool,
    pub(crate) show_lookup_codes: bool,
    /// The native backend has no reveal, so shown codes can't be fetched again.
    pub(crate) lookup_codes_shown_once: bool,
    /// Empty when the operator hasn't enabled webauthn in `kratos.yml`.
    pub(crate) webauthn_nodes: Vec<InputView>,
    pub(crate) webauthn_enabled: bool,
    /// Kratos-served `/.well-known/ory/webauthn.js` helper, rendered verbatim so
    /// it agrees with the running Kratos's flow wire format.
    pub(crate) webauthn_scripts: Vec<ScriptView>,
    pub(crate) referrer_banner: Option<crate::handoff::ReferrerBannerView>,
}

pub(crate) async fn settings_2fa(
    State(state): State<AppState>,
    Query(query): Query<FlowQuery>,
    headers: HeaderMap,
    sess: crate::extractors::RequireRawSession,
    csrf: crate::extractors::Csrf,
    banner: crate::handoff::ReferrerBanner,
    crate::page_chrome::ReqLocale(locale): crate::page_chrome::ReqLocale,
) -> Response {
    let needs_step_up = sess
        .session
        .requires_second_factor_step_up(state.cfg.auth.session_assurance_policy);
    let strong_factor = if needs_step_up {
        // Fail closed BEFORE minting any Kratos/Native settings flow: allow the
        // AAL1 escape hatch ONLY when the identity has neither a Passkey nor
        // any AAL2 factor enrolled yet. Accounts with a Passkey enrolled must
        // sign in with their Passkey rather than opening /settings/2fa from a
        // password-only session.
        let check =
            crate::extractors::StrongFactorCheck::resolve(&state, &sess.session, &sess.identity_id)
                .await;
        if check.is_enrolled() {
            return Redirect::to(&crate::auth::aal2_step_up_url("/settings/2fa")).into_response();
        }
        Some(check)
    } else {
        None
    };

    match fetch_settings_subpage(
        &state,
        &headers,
        &query,
        SettingsSection::TwoFactor,
        &sess.session,
        &locale,
    )
    .await
    {
        Ok((session, flow)) => {
            if let Some(ref check) = strong_factor
                && check
                    .blocks_step_up_enrolment(&state, &flow, &session, &sess.identity_id)
                    .await
            {
                return Redirect::to(&crate::auth::aal2_step_up_url("/settings/2fa"))
                    .into_response();
            }
            let memberships = crate::orgs::memberships_or_empty(
                crate::orgs::list_memberships(&state.db, &sess.identity_id).await,
            );
            render_2fa(
                &state,
                &memberships,
                &headers,
                &csrf.0,
                &session,
                &flow,
                banner.0,
                locale,
                needs_step_up,
            )
        }
        Err(resp) => resp,
    }
}

#[allow(clippy::too_many_arguments)]
fn render_2fa(
    state: &AppState,
    memberships: &[crate::orgs::Membership],
    headers: &HeaderMap,
    csrf_token: &str,
    session: &Session,
    flow: &Flow,
    referrer_banner: Option<crate::handoff::ReferrerBannerView>,
    locale: crate::locale::LanguageIdentifier,
    is_aal1_enrolment: bool,
) -> Response {
    let group = |name: &str| -> Vec<InputView> { flow.inputs(name).cloned().collect() };
    let mut hidden_defaults = flow.default_hidden();
    let mut totp_nodes = group("totp");
    let mut lookup_nodes = group("lookup_secret");
    let mut webauthn_nodes = group("webauthn");
    translate_inputs(&mut hidden_defaults, &locale);
    translate_inputs(&mut totp_nodes, &locale);
    translate_inputs(&mut lookup_nodes, &locale);
    translate_inputs(&mut webauthn_nodes, &locale);
    if is_aal1_enrolment {
        // In the password-only AAL1 enrolment escape hatch, never expose
        // destructive remove actions for legacy passwordless WebAuthn keys or
        // any lookup_secret controls (disable/regenerate/reveal/confirm).
        webauthn_nodes.retain(|n| n.name != "webauthn_remove");
        lookup_nodes.clear();
    } else {
        let mut passkey_nodes = group("passkey");
        translate_inputs(&mut passkey_nodes, &locale);
        webauthn_nodes.extend(passkey_nodes);
    }

    // Promote the non-destructive CTA in each section (Verify / Generate / Add
    // key); unlink/disable/regenerate stay secondary.
    promote_primary(&mut totp_nodes, &["totp_code"]);
    promote_primary(
        &mut lookup_nodes,
        &["lookup_secret_confirm", "lookup_secret_regenerate"],
    );
    promote_primary(&mut webauthn_nodes, &["webauthn_register_trigger"]);

    let PageFlags {
        totp_enrolled,
        mut lookup_enrolled,
        mut show_lookup_codes,
        mut needs_recovery_codes,
    } = page_flags(flow);
    let mut lookup_codes = flow.lookup_codes.clone();
    if is_aal1_enrolment {
        // Unfiltered flow nodes for legacy passwordless WebAuthn keys or
        // all-spent lookup_secret rows must not drive enrolled badges or dead
        // `#recovery-codes` warnings while on the AAL1 enrolment escape hatch.
        lookup_enrolled = false;
        show_lookup_codes = false;
        needs_recovery_codes = false;
        lookup_codes.clear();
    }
    let webauthn_enabled = !webauthn_nodes.is_empty();
    let webauthn_scripts = flow.webauthn_scripts();

    let mut msgs = flow.messages.clone();
    translate_messages(&mut msgs, &locale);
    render(&Settings2faTemplate {
        chrome: PageChrome::from_parts_themed(
            state,
            memberships,
            headers,
            session.email(),
            session.addresses(),
            csrf_token.to_string(),
            locale,
        ),
        form_action: flow.form_action.clone(),
        form_method: flow.form_method.clone(),
        flow_messages: msgs,
        hidden_defaults,
        totp_nodes,
        totp_qr: flow.totp_qr.clone(),
        totp_secret: flow.totp_secret.clone(),
        totp_enrolled,
        lookup_nodes,
        lookup_codes,
        lookup_enrolled,
        needs_recovery_codes,
        show_lookup_codes,
        lookup_codes_shown_once: cfg!(feature = "identity-native"),
        webauthn_nodes,
        webauthn_enabled,
        webauthn_scripts,
        referrer_banner,
    })
}

/// What the 2FA page shows, read off the flow's nodes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PageFlags {
    pub(crate) totp_enrolled: bool,
    pub(crate) lookup_enrolled: bool,
    pub(crate) show_lookup_codes: bool,
    pub(crate) needs_recovery_codes: bool,
}

pub(crate) fn page_flags(flow: &Flow) -> PageFlags {
    let totp_enrolled = flow.has_node("totp", "totp_unlink");
    let lookup_enrolled = flow.has_node("lookup_secret", "lookup_secret_disable");
    // Kratos offers the reveal button before disclosure, not alongside the codes.
    let show_lookup_codes = !flow.lookup_codes.is_empty();
    // Enrolment (vs merely-enabled) is signalled by the per-credential remove
    // node Kratos emits for each registered authenticator.
    #[cfg(feature = "identity-ory")]
    let webauthn_enrolled =
        flow.has_node("webauthn", "webauthn_remove") || flow.has_node("passkey", "passkey_remove");
    // A native passkey is a way to sign in, not a second factor.
    #[cfg(feature = "identity-native")]
    let webauthn_enrolled = flow.has_node("webauthn", "webauthn_remove");
    PageFlags {
        totp_enrolled,
        lookup_enrolled,
        show_lookup_codes,
        needs_recovery_codes: (totp_enrolled || webauthn_enrolled) && !lookup_enrolled,
    }
}

/// Mark the input named in `primary_names` as the form's primary CTA, falling
/// back to the first non-destructive button.
///
/// `"button"` is included because Kratos's WebAuthn / passkey trigger nodes are
/// `type="button"` (clicks fire JS, not a submit); excluding them leaves those
/// forms with no primary-styled action.
fn promote_primary(nodes: &mut [InputView], primary_names: &[&str]) {
    let is_button = |n: &InputView| n.input_type == "submit" || n.input_type == "button";
    let mut found = false;
    for node in nodes.iter_mut() {
        if is_button(node) && primary_names.contains(&node.name.as_str()) {
            node.is_primary = true;
            found = true;
        }
    }
    if !found {
        // Never promote a destructive action (e.g. a `webauthn_remove` button
        // Kratos emits before the add trigger).
        let is_destructive = |n: &InputView| n.name.ends_with("_remove");
        if let Some(first) = nodes
            .iter_mut()
            .find(|n| is_button(n) && !is_destructive(n))
        {
            first.is_primary = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::page_flags;
    use crate::flow_json::project;

    fn remove_node(group: &str, name: &str) -> serde_json::Value {
        json!({
            "type": "input",
            "group": group,
            "attributes": { "name": name, "type": "submit", "value": "row" },
            "messages": [],
        })
    }

    fn needs_recovery_codes(nodes: &[serde_json::Value]) -> bool {
        page_flags(&project(&json!({ "ui": { "nodes": nodes } }))).needs_recovery_codes
    }

    #[test]
    fn a_security_key_without_lookup_codes_needs_recovery_codes() {
        assert!(needs_recovery_codes(&[remove_node(
            "webauthn",
            "webauthn_remove"
        )]));
        assert!(!needs_recovery_codes(&[]));
    }

    #[test]
    fn a_passkey_counts_as_a_second_factor_only_on_kratos() {
        let passkey = [remove_node("passkey", "passkey_remove")];
        assert_eq!(
            needs_recovery_codes(&passkey),
            cfg!(feature = "identity-ory")
        );
    }

    #[cfg(feature = "identity-ory")]
    #[tokio::test]
    async fn settings_2fa_escape_hatch_blocks_passkey_and_aal2_accounts_and_strips_passkey_nodes() {
        use std::sync::{Arc, Mutex};

        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use axum::response::IntoResponse;
        use tower::ServiceExt as _;

        use crate::backend::identity::{Aal, AuthMethod, Identity, Session, WhoamiOutcome};
        use crate::config::{AppConfig, SessionAssurancePolicy};
        use crate::orgs::middleware::CachedWhoami;
        use crate::state::AppState;

        async fn run(
            admin_status: StatusCode,
            identity_creds: serde_json::Value,
            flow_nodes: serde_json::Value,
            method: &str,
        ) -> (StatusCode, Option<String>, String, Vec<String>) {
            let calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let calls_clone = calls.clone();
            let kratos = axum::Router::new().fallback(move |req: axum::extract::Request| {
                let calls = calls_clone.clone();
                let identity_creds = identity_creds.clone();
                let flow_nodes = flow_nodes.clone();
                async move {
                    let path = req.uri().path().to_string();
                    calls.lock().unwrap().push(path.clone());
                    if path.starts_with("/admin/identities/") {
                        if admin_status != StatusCode::OK {
                            return admin_status.into_response();
                        }
                        return axum::Json(json!({
                            "id": "u1",
                            "schema_id": "default",
                            "schema_url": "",
                            "traits": { "email": "u1@example.com" },
                            "credentials": identity_creds,
                        }))
                        .into_response();
                    }
                    axum::Json(json!({
                        "id": "f1",
                        "state": "show_form",
                        "request_url": "https://id.example.com/self-service/settings/browser?return_to=https%3A%2F%2Fid.example.com%2Fsettings%2F2fa",
                        "ui": {
                            "action": "https://kratos.test/self-service/settings?flow=f1",
                            "method": "POST",
                            "nodes": flow_nodes,
                        }
                    }))
                    .into_response()
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, kratos).await.unwrap() });

            let mut cfg = AppConfig::test_fixture();
            cfg.kratos.public_url = base.clone();
            cfg.kratos.admin_url = base;
            cfg.auth.session_assurance_policy =
                SessionAssurancePolicy::PasswordRequiresSecondFactor;
            let db = crate::db::test_pool().await;
            let identity = crate::backend::build_identity(
                &cfg,
                &db,
                &crate::secrets::Secrets::single(&[0x42; 32]),
            );
            let app = axum::Router::new()
                .route("/settings/2fa", axum::routing::get(super::settings_2fa))
                .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));

            let session = Session {
                id: "s1".into(),
                active: Some(true),
                authenticator_assurance_level: Some(Aal::Aal1),
                authentication_methods: Some(vec![AuthMethod {
                    method: Some(method.into()),
                    aal: Some(Aal::Aal1),
                    ..AuthMethod::default()
                }]),
                identity: Some(Box::new(Identity {
                    id: "u1".into(),
                    schema_id: "default".into(),
                    traits: Some(json!({ "email": "u1@example.com" })),
                    ..Default::default()
                })),
                ..Default::default()
            };
            let mut req = Request::get("/settings/2fa?flow=f1")
                .header(header::COOKIE, "ory_kratos_session=tok")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(CachedWhoami(Arc::new(WhoamiOutcome::Ok(Box::new(session)))));
            let resp = app.oneshot(req).await.unwrap();
            let status = resp.status();
            let loc = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let body = String::from_utf8_lossy(&bytes).into_owned();
            let seen = calls.lock().unwrap().clone();
            (status, loc, body, seen)
        }

        let enroll_nodes = json!([
            {
                "type": "input",
                "group": "totp",
                "attributes": { "name": "totp_code", "type": "text" },
                "messages": []
            },
            {
                "type": "input",
                "group": "passkey",
                "attributes": { "name": "passkey_settings_register", "type": "button", "value": "add-pk" },
                "messages": []
            }
        ]);

        // 1. Password-only account with NO strong factors -> 200 OK, passkey nodes stripped.
        let (status, _, body, _) = run(
            StatusCode::OK,
            json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
            enroll_nodes.clone(),
            "password",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("totp_code"));
        assert!(!body.contains("passkey_settings_register"));

        // 2. Password-only session on Passkey-enrolled account -> 303 step-up BEFORE fetching flow!
        let (status, loc, _, seen) = run(
            StatusCode::OK,
            json!({
                "password": { "config": { "hashed_password": "$argon2" } },
                "passkey": { "config": { "credentials": [{ "id": "pk-1" }] } }
            }),
            enroll_nodes.clone(),
            "password",
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(
            loc.as_deref(),
            Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
        );
        assert!(
            seen.iter().all(|p| !p.contains("/self-service/settings")),
            "{seen:?}"
        );

        // 3. Password-only session on TOTP-enrolled account -> 303 step-up BEFORE fetching flow!
        let (status, loc, _, seen) = run(
            StatusCode::OK,
            json!({ "totp": { "config": { "totp_url": "otpauth://..." } } }),
            enroll_nodes.clone(),
            "password",
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(
            loc.as_deref(),
            Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
        );
        assert!(
            seen.iter().all(|p| !p.contains("/self-service/settings")),
            "{seen:?}"
        );

        // 4. Admin lookup HTTP 500 -> fails closed to 303 step-up BEFORE fetching flow!
        let (status, loc, _, seen) = run(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({}),
            enroll_nodes.clone(),
            "password",
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(
            loc.as_deref(),
            Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
        );
        assert!(
            seen.iter().all(|p| !p.contains("/self-service/settings")),
            "{seen:?}"
        );

        // 5. Empty admin credentials paired with a `passkey_remove` flow node -> secondary guard blocks!
        let remove_nodes = json!([
            {
                "type": "input",
                "group": "passkey",
                "attributes": { "name": "passkey_remove", "type": "submit", "value": "pk-1" },
                "messages": []
            }
        ]);
        let (status, loc, _, _) = run(
            StatusCode::OK,
            json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
            remove_nodes,
            "password",
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(
            loc.as_deref(),
            Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
        );

        // 6. Passkey AAL1 session on Passkey-enrolled account -> 200 OK with passkey nodes shown.
        let (status, _, body, _) = run(
            StatusCode::OK,
            json!({ "passkey": { "config": { "credentials": [{ "id": "pk-1" }] } } }),
            enroll_nodes.clone(),
            "passkey",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("passkey_settings_register"));

        // 7. Legacy passwordless WebAuthn (`is_passwordless: true`) + `webauthn_remove` node ->
        //    200 OK (no livelock!), with `webauthn_remove` stripped while `totp_code` stays usable.
        let webauthn_remove_nodes = json!([
            {
                "type": "input",
                "group": "totp",
                "attributes": { "name": "totp_code", "type": "text" },
                "messages": []
            },
            {
                "type": "input",
                "group": "webauthn",
                "attributes": { "name": "webauthn_remove", "type": "submit", "value": "wk-1" },
                "messages": []
            }
        ]);
        let (status, _, body, _) = run(
            StatusCode::OK,
            json!({
                "password": { "config": { "hashed_password": "$argon2" } },
                "webauthn": { "config": { "credentials": [{ "id": "wk-1", "is_passwordless": true }] } }
            }),
            webauthn_remove_nodes.clone(),
            "password",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("totp_code"), "{body}");
        assert!(!body.contains("webauthn_remove"), "{body}");
        assert!(!body.contains("#recovery-codes"), "{body}");

        // 8. Non-passwordless WebAuthn security key (`is_passwordless: false`) -> 303 step-up!
        let (status, loc, _, _) = run(
            StatusCode::OK,
            json!({
                "password": { "config": { "hashed_password": "$argon2" } },
                "webauthn": { "config": { "credentials": [{ "id": "wk-2", "is_passwordless": false }] } }
            }),
            webauthn_remove_nodes.clone(),
            "password",
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(
            loc.as_deref(),
            Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
        );

        // 9. Empty admin credentials + `webauthn_remove` node -> secondary guard fails closed to 303!
        let (status, loc, _, _) = run(
            StatusCode::OK,
            json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
            webauthn_remove_nodes.clone(),
            "password",
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(
            loc.as_deref(),
            Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
        );

        // 10. Session-populated `has_enrolled_strong_factor: Some(false)` with legacy passwordless
        //     WebAuthn in `session.identity.credentials` skips `/admin/identities/` completely,
        //     renders 200 OK, and strips `webauthn_remove` + passkey nodes.
        let calls_fast: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let calls_fast_cl = calls_fast.clone();
        let fast_nodes = webauthn_remove_nodes.clone();
        let kratos_fast = axum::Router::new().fallback(move |req: Request<Body>| {
            let calls = calls_fast_cl.clone();
            let nodes = fast_nodes.clone();
            async move {
                calls.lock().unwrap().push(req.uri().path().to_string());
                axum::Json(json!({
                    "id": "f1",
                    "state": "show_form",
                    "request_url": "https://id.example.com/self-service/settings/browser?return_to=https%3A%2F%2Fid.example.com%2Fsettings%2F2fa",
                    "ui": {
                        "action": "https://kratos.test/self-service/settings?flow=f1",
                        "method": "POST",
                        "nodes": nodes,
                    }
                }))
                .into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, kratos_fast).await.unwrap() });
        let mut cfg = AppConfig::test_fixture();
        cfg.kratos.public_url = base.clone();
        cfg.kratos.admin_url = base;
        cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
        let db = crate::db::test_pool().await;
        let identity = crate::backend::build_identity(
            &cfg,
            &db,
            &crate::secrets::Secrets::single(&[0x42; 32]),
        );
        let app = axum::Router::new()
            .route("/settings/2fa", axum::routing::get(super::settings_2fa))
            .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));
        let mut creds = std::collections::HashMap::new();
        creds.insert(
            "webauthn".into(),
            crate::backend::identity::Credential {
                config: Some(json!({
                    "credentials": [{ "id": "wk-1", "is_passwordless": true }]
                })),
                ..Default::default()
            },
        );
        let fast_sess = Session {
            id: "s1".into(),
            active: Some(true),
            authenticator_assurance_level: Some(Aal::Aal1),
            authentication_methods: Some(vec![AuthMethod {
                method: Some("password".into()),
                aal: Some(Aal::Aal1),
                ..AuthMethod::default()
            }]),
            identity: Some(Box::new(Identity {
                id: "u1".into(),
                schema_id: "default".into(),
                traits: Some(json!({ "email": "u1@example.com" })),
                has_enrolled_strong_factor: Some(false),
                credentials: Some(creds),
                ..Default::default()
            })),
            ..Default::default()
        };
        let mut req = Request::get("/settings/2fa?flow=f1")
            .header(header::COOKIE, "ory_kratos_session=tok")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(CachedWhoami(Arc::new(WhoamiOutcome::Ok(Box::new(
                fast_sess,
            )))));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&bytes);
        assert!(body.contains("totp_code"), "{body}");
        assert!(!body.contains("webauthn_remove"), "{body}");
        let seen = calls_fast.lock().unwrap().clone();
        assert!(
            seen.iter().all(|p| !p.contains("/admin/identities/")),
            "session-populated fast path must skip Admin API: {seen:?}"
        );

        // 11. `totp_unlink` and `lookup_secret_disable` flow nodes block the AAL1 escape hatch
        //     even when Admin reports no strong factor enrolled.
        for (group, name) in [
            ("totp", "totp_unlink"),
            ("lookup_secret", "lookup_secret_disable"),
        ] {
            let (status, loc, _, _) = run(
                StatusCode::OK,
                json!({ "password": { "config": { "hashed_password": "$argon2" } } }),
                json!([remove_node(group, name)]),
                "password",
            )
            .await;
            assert_eq!(status, StatusCode::SEE_OTHER, "{group}/{name}");
            assert_eq!(
                loc.as_deref(),
                Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa"),
                "{group}/{name}"
            );
        }

        // 11b. All-spent `lookup_secret` codes + `lookup_secret_disable`/`regenerate`/`reveal` nodes ->
        //      200 OK (no livelock!), with all lookup controls and enrolled/warning badges suppressed on AAL1.
        let spent_lookup_nodes = json!([
            {
                "type": "input",
                "group": "totp",
                "attributes": { "name": "totp_code", "type": "text" },
                "messages": []
            },
            remove_node("lookup_secret", "lookup_secret_disable"),
            remove_node("lookup_secret", "lookup_secret_regenerate"),
            remove_node("lookup_secret", "lookup_secret_reveal"),
        ]);
        let (status, _, body, _) = run(
            StatusCode::OK,
            json!({
                "password": { "config": { "hashed_password": "$argon2" } },
                "lookup_secret": {
                    "config": {
                        "recovery_codes": [
                            { "code": "used-1", "used_at": "2026-01-01T00:00:00Z" }
                        ]
                    }
                }
            }),
            spent_lookup_nodes,
            "password",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("totp_code"), "{body}");
        assert!(!body.contains("lookup_secret_disable"), "{body}");
        assert!(!body.contains("lookup_secret_regenerate"), "{body}");
        assert!(!body.contains("lookup_secret_reveal"), "{body}");
        assert!(!body.contains("#recovery-codes"), "{body}");

        // 12. Fallback `admin_get_identity_full` inside `StrongFactorCheck::blocks_step_up_enrolment`
        //     when `session.identity` carries `has_enrolled_strong_factor: Some(false)` with
        //     `credentials: None`: allows legacy passwordless WebAuthn, blocks a security key,
        //     and fails closed on Admin HTTP 500.
        for (admin_status, is_passwordless, expected_status) in [
            (StatusCode::OK, true, StatusCode::OK),
            (StatusCode::OK, false, StatusCode::SEE_OTHER),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                true,
                StatusCode::SEE_OTHER,
            ),
        ] {
            let webauthn_nodes = webauthn_remove_nodes.clone();
            let kratos_fb = axum::Router::new().fallback(move |req: Request<Body>| {
                let webauthn_nodes = webauthn_nodes.clone();
                async move {
                    if req.uri().path().starts_with("/admin/identities/") {
                        if admin_status != StatusCode::OK {
                            return admin_status.into_response();
                        }
                        return axum::Json(json!({
                            "id": "u1",
                            "schema_id": "default",
                            "schema_url": "",
                            "traits": { "email": "u1@example.com" },
                            "credentials": {
                                "password": { "config": { "hashed_password": "$argon2" } },
                                "webauthn": { "config": { "credentials": [{ "id": "wk-1", "is_passwordless": is_passwordless }] } }
                            }
                        }))
                        .into_response();
                    }
                    axum::Json(json!({
                        "id": "f1",
                        "state": "show_form",
                        "request_url": "https://id.example.com/self-service/settings/browser?return_to=https%3A%2F%2Fid.example.com%2Fsettings%2F2fa",
                        "ui": {
                            "action": "https://kratos.test/self-service/settings?flow=f1",
                            "method": "POST",
                            "nodes": webauthn_nodes,
                            "messages": [{ "id": 4000010, "type": "error", "text": "Account not active yet." }]
                        }
                    }))
                    .into_response()
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, kratos_fb).await.unwrap() });
            let mut cfg = AppConfig::test_fixture();
            cfg.kratos.public_url = base.clone();
            cfg.kratos.admin_url = base;
            cfg.auth.session_assurance_policy =
                SessionAssurancePolicy::PasswordRequiresSecondFactor;
            let db = crate::db::test_pool().await;
            let identity = crate::backend::build_identity(
                &cfg,
                &db,
                &crate::secrets::Secrets::single(&[0x42; 32]),
            );
            let app = axum::Router::new()
                .route("/settings/2fa", axum::routing::get(super::settings_2fa))
                .with_state(AppState::for_test(cfg, db, identity, &[0x42; 32]));
            let fb_sess = Session {
                id: "s1".into(),
                active: Some(true),
                authenticator_assurance_level: Some(Aal::Aal1),
                authentication_methods: Some(vec![AuthMethod {
                    method: Some("password".into()),
                    aal: Some(Aal::Aal1),
                    ..AuthMethod::default()
                }]),
                identity: Some(Box::new(Identity {
                    id: "u1".into(),
                    schema_id: "default".into(),
                    traits: Some(json!({ "email": "u1@example.com" })),
                    has_enrolled_strong_factor: Some(false),
                    credentials: None,
                    ..Default::default()
                })),
                ..Default::default()
            };
            let mut req = Request::get("/settings/2fa?flow=f1")
                .header(header::COOKIE, "ory_kratos_session=tok")
                .body(Body::empty())
                .unwrap();
            req.extensions_mut()
                .insert(CachedWhoami(Arc::new(WhoamiOutcome::Ok(Box::new(fb_sess)))));
            let resp = app.oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                expected_status,
                "is_passwordless={is_passwordless}"
            );
            if expected_status == StatusCode::OK {
                let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let body = String::from_utf8_lossy(&bytes);
                assert!(body.contains(r#"href="/verification""#), "{body}");
                assert!(!body.contains("webauthn_remove"), "{body}");
            }
        }
    }

    #[tokio::test]
    async fn settings_2fa_uses_session_populated_strong_factor_fast_path() {
        use axum::body::Body;
        use axum::http::{Request, StatusCode, header};
        use std::sync::Arc;
        use tower::ServiceExt;

        use crate::backend::identity::{Aal, AuthMethod, Identity, Session, WhoamiOutcome};
        use crate::config::{AppConfig, SessionAssurancePolicy};
        use crate::orgs::middleware::CachedWhoami;
        use crate::state::AppState;

        let mut cfg = AppConfig::test_fixture();
        cfg.auth.session_assurance_policy = SessionAssurancePolicy::PasswordRequiresSecondFactor;
        let db = crate::db::test_pool().await;
        let secret = [0x42u8; 32];
        let identity =
            crate::backend::build_identity(&cfg, &db, &crate::secrets::Secrets::single(&secret));
        let app = axum::Router::new()
            .route("/settings/2fa", axum::routing::get(super::settings_2fa))
            .with_state(AppState::for_test(cfg, db, identity, &secret));

        // `has_enrolled_strong_factor: Some(true)` redirects immediately before any flow fetch
        // on BOTH `identity-ory` and `identity-native` builds.
        let session = Session {
            id: "s1".into(),
            active: Some(true),
            authenticator_assurance_level: Some(Aal::Aal1),
            authentication_methods: Some(vec![AuthMethod {
                method: Some("password".into()),
                aal: Some(Aal::Aal1),
                ..AuthMethod::default()
            }]),
            identity: Some(Box::new(Identity {
                id: "u1".into(),
                schema_id: "default".into(),
                traits: Some(json!({ "email": "u1@example.com" })),
                has_enrolled_strong_factor: Some(true),
                ..Default::default()
            })),
            ..Default::default()
        };
        let mut req = Request::get("/settings/2fa?flow=f1")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(CachedWhoami(Arc::new(WhoamiOutcome::Ok(Box::new(session)))));
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            resp.headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/login?aal=aal2&return_to=%2Fsettings%2F2fa")
        );
    }
}
