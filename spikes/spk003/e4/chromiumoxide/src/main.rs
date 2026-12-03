//! SPK-003 E4 probe (throwaway): chromiumoxide drives a Chromium that is already running with a
//! DevTools port, whose NSS database holds the persona's certificate and whose managed policy
//! (AutoSelectCertificateForUrls) selects it, so the certificate goes through the browser's own TLS.
//!
//!   e4-chromiumoxide capture <out-dir> <user-id>   sign-up page + notice band at 1280x800, then
//!                                                  submit the sign-up form as <user-id>
//!   e4-chromiumoxide visit <path>                  open <path> in a fresh browser context, print
//!                                                  the title and the first heading
//!
//! Env: CDP (default http://127.0.0.1:9223), LOGIN (default https://login.sigillr.localhost:18444).
use std::time::Instant;

use chromiumoxide::cdp::browser_protocol::emulation::SetDeviceMetricsOverrideParams;
use chromiumoxide::cdp::browser_protocol::page::{CaptureScreenshotFormat, Viewport};
use chromiumoxide::cdp::browser_protocol::target::{
    CreateBrowserContextParams, CreateTargetParams,
};
use chromiumoxide::page::ScreenshotParams;
use chromiumoxide::{Browser, Page};
use futures::StreamExt;

type R<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

async fn fresh_page(browser: &Browser) -> R<Page> {
    let ctx = browser
        .create_browser_context(CreateBrowserContextParams::default())
        .await?;
    let target = CreateTargetParams::builder()
        .url("about:blank")
        .browser_context_id(ctx)
        .build()?;
    let page = browser.new_page(target).await?;
    page.execute(SetDeviceMetricsOverrideParams::new(1280, 800, 1.0, false))
        .await?;
    Ok(page)
}

async fn heading(page: &Page) -> R<String> {
    let v = page
        .evaluate("(document.querySelector('h1')||{}).textContent||''")
        .await?;
    Ok(v.into_value::<String>()?.trim().to_string())
}

#[tokio::main]
async fn main() -> R<()> {
    let args: Vec<String> = std::env::args().collect();
    let cdp = std::env::var("CDP").unwrap_or_else(|_| "http://127.0.0.1:9223".into());
    let login =
        std::env::var("LOGIN").unwrap_or_else(|_| "https://login.sigillr.localhost:18444".into());
    let t0 = Instant::now();
    let (browser, mut handler) = Browser::connect(cdp).await?;
    let h = tokio::spawn(async move { while handler.next().await.is_some() {} });
    println!("connect {:.2}s", t0.elapsed().as_secs_f64());

    match args.get(1).map(String::as_str) {
        Some("capture") => {
            let out = std::path::PathBuf::from(&args[2]);
            let user_id = &args[3];
            std::fs::create_dir_all(&out)?;
            let t = Instant::now();
            let page = fresh_page(&browser).await?;
            page.goto(format!("{login}/signup")).await?;
            page.wait_for_navigation().await?;
            println!(
                "signup title={:?} h1={:?}",
                page.get_title().await?,
                heading(&page).await?
            );
            let png = page
                .screenshot(
                    ScreenshotParams::builder()
                        .format(CaptureScreenshotFormat::Png)
                        .build(),
                )
                .await?;
            std::fs::write(out.join("sign-up-1280.png"), png)?;
            // The notice band: as the current tool's band_shot, 16 px above and below the block,
            // the viewport's full width. chromiumoxide 0.9.1's Element::screenshot adds the scroll
            // offset twice (element.rs, screenshot), so the clip is given in page coordinates here.
            let band: Vec<f64> = page
                .evaluate(
                    r#"(() => { const r = document.querySelector("form[data-publishes] [data-notice]").getBoundingClientRect();
const top = Math.max(0, Math.floor(r.top + window.scrollY) - 16);
return [top, Math.ceil(r.bottom + window.scrollY) + 16 - top, document.documentElement.clientWidth]; })()"#,
                )
                .await?
                .into_value()?;
            let png = page
                .screenshot(
                    ScreenshotParams::builder()
                        .format(CaptureScreenshotFormat::Png)
                        .capture_beyond_viewport(true)
                        .clip(Viewport {
                            x: 0.0,
                            y: band[0],
                            width: band[2],
                            height: band[1],
                            scale: 1.0,
                        })
                        .build(),
                )
                .await?;
            std::fs::write(out.join("permanence-notice-1280.png"), png)?;
            println!("two captures {:.2}s", t.elapsed().as_secs_f64());

            // The form flow through the browser's own TLS: CSRF token, Origin/Sec-Fetch-Site.
            let t = Instant::now();
            page.find_element("#user_id")
                .await?
                .click()
                .await?
                .type_str(user_id)
                .await?;
            page.find_element("input[name=notice_ack]")
                .await?
                .click()
                .await?;
            let state = page
                .evaluate("JSON.stringify([document.querySelector('#user_id').value, document.querySelector('input[name=notice_ack]').checked, document.querySelector('form[data-publishes]').checkValidity()])")
                .await?
                .into_value::<String>()?;
            println!("form before submit [user_id, notice_ack, valid] = {state}");
            page.find_element("form[data-publishes] button[type=submit]")
                .await?
                .click()
                .await?;
            // A click's navigation starts after the click returns: wait for the URL to change.
            for _ in 0..100 {
                if !page.url().await?.unwrap_or_default().ends_with("/signup") {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            page.wait_for_navigation().await?;
            println!(
                "submit url={:?} title={:?} h1={:?} {:.2}s",
                page.url().await?,
                page.get_title().await?,
                heading(&page).await?,
                t.elapsed().as_secs_f64()
            );
        }
        Some("visit") => {
            let t = Instant::now();
            let page = fresh_page(&browser).await?;
            page.goto(format!("{login}{}", args[2])).await?;
            page.wait_for_navigation().await?;
            println!(
                "visit url={:?} title={:?} h1={:?} {:.2}s",
                page.url().await?,
                page.get_title().await?,
                heading(&page).await?,
                t.elapsed().as_secs_f64()
            );
        }
        _ => return Err("usage: capture <out> <user-id> | visit <path>".into()),
    }
    println!("total {:.2}s", t0.elapsed().as_secs_f64());
    drop(browser);
    h.abort();
    Ok(())
}
