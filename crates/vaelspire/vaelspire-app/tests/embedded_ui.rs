//! Embedded Obsidian Forge `SvelteKit` UI integration tests.
#![cfg(feature = "embed-ui")]

use laravel::testing::prelude::*;
use vaelspire_app::{UiMode, VaelspireBootstrapConfig, VaelspireRouteConfig, build_application};

#[tokio::test]
async fn embedded_ui_serves_assets_redirects_and_respects_ui_mode() {
    let embedded = build_application(VaelspireBootstrapConfig::for_testing())
        .expect("build app with embedded ui");

    let root = embedded.get("/").await;
    root.assert_status(307);
    assert_eq!(
        root.header("location"),
        Some("/ui/"),
        "root should redirect temporarily to /ui/"
    );

    let index = embedded.get("/ui/").await;
    index.assert_status(200);
    assert!(index.text().contains("<html"));

    // Deep links fall back cleanly to SPA index.html.
    let spa = embedded.get("/ui/admin").await;
    spa.assert_status(200);
    assert!(spa.text().contains("<html"));

    // API-only mode disables embedded UI routes while platform routes remain active.
    let mut api_only_cfg = VaelspireBootstrapConfig::for_testing();
    api_only_cfg.routes = VaelspireRouteConfig::default().with_ui_mode(UiMode::ApiOnly);
    let api_only = build_application(api_only_cfg).expect("build api-only app");
    api_only.get("/healthz").await.assert_status(200);
    api_only.get("/ui/").await.assert_status(404);
}
