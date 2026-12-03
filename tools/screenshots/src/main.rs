//! Capture screenshots of Sigillr's pages through a Selenium Grid.
//!
//! Talks WebDriver to a Chromium in Docker (see `capture.sh` and `docker-compose.yml`), points it at
//! a local quickstart instance, and writes one PNG per screen plus `manifest.json` into the output
//! folder. The browser presents the quickstart's client certificate by itself (a managed policy in
//! the container), one persona at a time, so one WebDriver session is made per persona.
//!
//! Environment:
//!   SELENIUM_URL  WebDriver endpoint of the grid   (default http://localhost:4444)
//!   SHOTS_BASE    base URL of the login host       (default https://login.sigillr.localhost:18444)
//!   SHOTS_PUBLIC  base URL of the public host      (default https://sigillr.localhost:18444)
//!   SHOTS_USER_ID the quickstart's user id          (default shots-demo)
//!   SHOTS_GRID    the grid's container name         (default sigillr-screenshots-grid)
//!   SHOTS_FORMS   on or off: also the form screens  (default on)
//!   OUT_DIR       output folder                     (default <repo>/docs/guide/images/screens)
//!
//! Every screen is captured in the light and the dark theme (`<name>-dark.png`), set through the
//! site's own theme switch storage. Then a reflow pass loads every screen, in both themes, at a
//! 320 pixel window and fails the run when a page scrolls sideways.
//!
//! `--check` runs no browser: it reports screenshots older than the page templates and exits 1.

mod manifest;
mod screens;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::json;
use thirtyfour::extensions::cdp::ChromeDevTools;
use thirtyfour::prelude::*;
use tokio::process::Command;

use manifest::{Entry, Manifest};
use screens::{Action, Host, Persona, Screen, Step, Theme};

fn env(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

#[tokio::main]
async fn main() -> Result<()> {
    let root = repo_root();
    let out = PathBuf::from(env(
        "OUT_DIR",
        &root.join("docs/guide/images/screens").to_string_lossy(),
    ));
    if std::env::args().any(|a| a == "--check") {
        let problems = manifest::check(&root, &out)?;
        for p in &problems {
            eprintln!("{p}");
        }
        std::process::exit(if problems.is_empty() { 0 } else { 1 });
    }

    let grid_url = env("SELENIUM_URL", "http://localhost:4444");
    let login = env("SHOTS_BASE", "https://login.sigillr.localhost:18444");
    let public = env("SHOTS_PUBLIC", "https://sigillr.localhost:18444");
    let base_of = |s: &Screen| match s.host {
        Host::Login => login.clone(),
        Host::Public => public.clone(),
    };
    let user_id = env("SHOTS_USER_ID", "shots-demo");
    let container = env("SHOTS_GRID", "sigillr-screenshots-grid");
    let forms = env("SHOTS_FORMS", "on") == "on";

    let tmp = out.join(".new");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;

    let all = screens::screens(forms);
    let mut entries = Vec::new();
    for persona in Persona::ALL {
        let mut mine: Vec<Screen> = all
            .iter()
            .copied()
            .filter(|s| s.persona == persona)
            .collect();
        if mine.is_empty() {
            continue;
        }
        // 1280 first: the phone frame is a device override that is cleared again before a wide shot.
        mine.sort_by_key(|s| std::cmp::Reverse(s.width));
        // The two-factor flow changes the identity's state, so it runs after every other screen.
        let (flows, mine): (Vec<Screen>, Vec<Screen>) =
            mine.into_iter().partition(|s| s.action.step().is_some());
        swap_persona(&container, persona).await?;
        let driver = new_session(&grid_url).await?;
        let result = async {
            let mut phone = false;
            for s in &mine {
                for theme in Theme::ALL {
                    let entry =
                        capture(&driver, &base_of(s), &user_id, s, theme, &tmp, &mut phone).await?;
                    println!(
                        "{}  {}x{}  {} bytes",
                        entry.file, entry.width, entry.height, entry.bytes
                    );
                    entries.push(entry);
                }
            }
            reflow(&driver, &mine, &base_of).await?;
            for s in &flows {
                for entry in capture_flow(&driver, &base_of(s), &user_id, s, &tmp).await? {
                    println!(
                        "{}  {}x{}  {} bytes",
                        entry.file, entry.width, entry.height, entry.bytes
                    );
                    entries.push(entry);
                }
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;
        let _ = driver.quit().await;
        if let Err(e) = result {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
    }

    // Success: move the set into place, then the manifest.
    std::fs::create_dir_all(&out)?;
    for e in &entries {
        std::fs::rename(tmp.join(&e.file), out.join(&e.file))?;
    }
    let _ = std::fs::remove_dir_all(&tmp);
    manifest::write(&out, &Manifest::new(manifest::pages_hash(&root)?, entries))?;
    println!("screenshots written to {}", out.display());
    Ok(())
}

async fn swap_persona(container: &str, persona: Persona) -> Result<()> {
    let status = Command::new("docker")
        .args(["exec", container, "bash", "/tmp/persona.sh", persona.name()])
        .status()
        .await
        .context("running docker")?;
    if !status.success() {
        bail!("persona.sh {} failed in {container}", persona.name());
    }
    Ok(())
}

async fn new_session(grid_url: &str) -> Result<WebDriver> {
    let mut caps = DesiredCapabilities::chrome();
    caps.accept_insecure_certs(true)?;
    for arg in [
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--hide-scrollbars",
        "--force-device-scale-factor=1",
    ] {
        caps.add_arg(arg)?;
    }
    WebDriver::new(grid_url, caps)
        .await
        .context("starting a browser session on the grid")
}

async fn wait_ready(driver: &WebDriver) -> Result<()> {
    for _ in 0..60 {
        let state = driver.execute("return document.readyState", vec![]).await?;
        if state.json().as_str() == Some("complete") {
            tokio::time::sleep(Duration::from_millis(400)).await; // fonts
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    bail!("the page did not finish loading");
}

/// The id of the transparent band `band_shot` lays over the page.
const BAND_ID: &str = "sigillr-screenshots-band";

/// An image of the page's band from 16 pixels above the element to 16 below it, at the viewport's
/// full width: a transparent element of that size is laid over the page, shot as an element (the
/// browser clips the page to it) and removed again.
async fn band_shot(driver: &WebDriver, selector: &str) -> Result<Vec<u8>> {
    driver.find(By::Css(selector)).await?;
    driver
        .execute(
            r#"const r = document.querySelector(arguments[0]).getBoundingClientRect();
const top = Math.max(0, Math.floor(r.top + window.scrollY) - 16);
const height = Math.ceil(r.bottom + window.scrollY) + 16 - top;
const band = document.createElement("div");
band.id = arguments[1];
band.style.cssText = "position:absolute;left:0;top:" + top + "px;width:" +
  document.documentElement.clientWidth + "px;height:" + height +
  "px;background:transparent;pointer-events:none;z-index:2147483647";
document.documentElement.appendChild(band);"#,
            vec![json!(selector), json!(BAND_ID)],
        )
        .await?;
    let png = driver
        .find(By::Id(BAND_ID))
        .await?
        .screenshot_as_png()
        .await?;
    driver
        .execute(
            "document.getElementById(arguments[0]).remove()",
            vec![json!(BAND_ID)],
        )
        .await?;
    Ok(png)
}

/// Sets the site's theme for this host through its own switch storage, and reloads the page.
async fn set_theme(driver: &WebDriver, theme: Theme) -> Result<()> {
    driver
        .execute(
            "window.localStorage.setItem(arguments[0], arguments[1])",
            vec![json!(screens::THEME_KEY), json!(theme.name())],
        )
        .await?;
    driver.refresh().await?;
    wait_ready(driver).await
}

/// The reflow pass: every screen, in both themes, at a 320 pixel window; fails when a page is
/// wider than the window. The device override is cleared again afterwards.
async fn reflow(
    driver: &WebDriver,
    mine: &[Screen],
    base_of: &impl Fn(&Screen) -> String,
) -> Result<()> {
    let dev = ChromeDevTools::new(driver.handle.clone());
    dev.execute_cdp_with_params(
        "Emulation.setDeviceMetricsOverride",
        json!({"width": screens::REFLOW_WIDTH, "height": 800, "deviceScaleFactor": 1, "mobile": true}),
    )
    .await?;
    let result = async {
        for s in mine {
            driver
                .goto(format!("{}{}", base_of(s), screens::route_now(s.route)))
                .await
                .with_context(|| s.file.to_string())?;
            wait_ready(driver).await?;
            if let Action::Click(selector) = s.action {
                let before = driver.title().await?;
                driver.find(By::Css(selector)).await?.click().await?;
                for _ in 0..40 {
                    if driver.title().await? != before {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                wait_ready(driver).await?;
            }
            for theme in Theme::ALL {
                set_theme(driver, theme).await?;
                let w = driver
                    .execute("return document.documentElement.scrollWidth", vec![])
                    .await?;
                let w = w.json().as_i64().unwrap_or(i64::MAX);
                screens::guard_reflow(s.file, theme, w)?;
                println!(
                    "{}  {}  fits {} px ({w})",
                    s.file,
                    theme.name(),
                    screens::REFLOW_WIDTH
                );
            }
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    dev.execute_cdp_with_params("Emulation.clearDeviceMetricsOverride", json!({}))
        .await?;
    result
}

/// A window whose viewport is 1280 by 800.
async fn wide_window(driver: &WebDriver) -> Result<()> {
    driver.set_window_rect(0, 0, 1280, 800).await?;
    // The window has borders: grow it by what the viewport lacks, so the image is 1280 by 800.
    let inner = driver
        .execute("return [window.innerWidth, window.innerHeight]", vec![])
        .await?;
    let (iw, ih) = (
        inner.json()[0].as_i64().unwrap_or(1280),
        inner.json()[1].as_i64().unwrap_or(800),
    );
    if iw != 1280 || ih != 800 {
        driver
            .set_window_rect(0, 0, (1280 + (1280 - iw)) as u32, (800 + (800 - ih)) as u32)
            .await?;
    }
    Ok(())
}

/// Presses a button and waits until the page's title is `title`.
async fn press_for(driver: &WebDriver, selector: &str, title: &str) -> Result<()> {
    driver.find(By::Css(selector)).await?.click().await?;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if driver.title().await.is_ok_and(|t| t.starts_with(title)) {
            return wait_ready(driver).await;
        }
    }
    bail!("no page titled {title:?} after pressing {selector}");
}

/// The first code of the secret on the set-up page, made in the page (HMAC-SHA-1, 30 seconds, six
/// digits: RFC 6238) so the tool needs no extra crate. The secret is the run's own and is never
/// written anywhere.
const TOTP_JS: &str = r#"
const done = arguments[arguments.length - 1];
(async () => {
  const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of arguments[0].replace(/=+$/, "").toUpperCase()) bits += abc.indexOf(c).toString(2).padStart(5, "0");
  const key = new Uint8Array(Math.floor(bits.length / 8)).map((_, i) => parseInt(bits.slice(i * 8, i * 8 + 8), 2));
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(Math.floor(Date.now() / 30000)));
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", k, counter));
  const o = h[19] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  done(String(n % 1000000).padStart(6, "0"));
})();
"#;

/// A screen shown once: the two-factor flow, taken once; the page is shot in both themes by
/// pressing the theme switch (a reload would lose it), then checked at the reflow width.
async fn capture_flow(
    driver: &WebDriver,
    base: &str,
    user_id: &str,
    s: &Screen,
    out: &Path,
) -> Result<Vec<Entry>> {
    let step = s.action.step().context("not a flow screen")?;
    wide_window(driver).await?;
    driver
        .goto(format!("{base}{}", screens::route_now(s.route)))
        .await?;
    wait_ready(driver).await?;
    let enrol = r#"form[action="/me/2fa/enrol"] button"#;
    match step {
        Step::Setup => press_for(driver, enrol, s.title).await?,
        Step::Codes => {
            press_for(driver, enrol, "Set up two-factor").await?;
            let secret = driver
                .find(By::Css("p.font-mono"))
                .await?
                .text()
                .await?
                .trim()
                .to_string();
            let code = driver
                .execute_async(TOTP_JS, vec![json!(secret)])
                .await?
                .json()
                .as_str()
                .context("no code")?
                .to_string();
            driver.find(By::Id("code")).await?.send_keys(code).await?;
            press_for(driver, r#"form[action="/me/2fa/confirm"] button"#, s.title).await?;
        }
        Step::Renew => press_for(driver, r#"form[action="/me/2fa/renew"] button"#, s.title).await?,
        Step::Disabled => {
            // The identity types its own user_id and acknowledges the notice; the account page
            // then shows the pending-disable banner.
            driver
                .find(By::Id("user_id"))
                .await?
                .send_keys(screens::LEAVER_ID)
                .await?;
            submit_publishing(
                driver,
                r#"form[action="/me/disable"] button[type=submit]"#,
                "",
            )
            .await?;
            driver.goto(format!("{base}/me")).await?;
            wait_ready(driver).await?;
        }
        Step::NostrOn => {
            driver
                .find(By::Css("input[name=key]"))
                .await?
                .send_keys(screens::NOSTR_KEY)
                .await?;
            submit_publishing(
                driver,
                r#"button[name=action][value=enable]"#,
                "points at the key",
            )
            .await?;
        }
    }
    let title = driver.title().await?;
    let text = driver.find(By::Css("body")).await?.text().await?;
    screens::guard_page_text(s, user_id, &title, &text)?;
    let mut entries = Vec::new();
    for theme in Theme::ALL {
        let file = theme.file(s.file);
        choose_theme(driver, theme).await?;
        let png = driver.screenshot_as_png().await?;
        let height = screens::guard_size(&file, &png, s.width)?;
        std::fs::write(out.join(&file), &png)?;
        entries.push(Entry {
            file,
            page: s.page.into(),
            route: s.route.into(),
            persona: s.persona.name().into(),
            theme: theme.name().into(),
            width: s.width,
            height,
            bytes: png.len() as u64,
            sha256: manifest::sha256_hex(&png),
        });
    }
    // The reflow pass on the same page, without leaving it.
    let dev = ChromeDevTools::new(driver.handle.clone());
    dev.execute_cdp_with_params(
        "Emulation.setDeviceMetricsOverride",
        json!({"width": screens::REFLOW_WIDTH, "height": 800, "deviceScaleFactor": 1, "mobile": true}),
    )
    .await?;
    let result = async {
        for theme in Theme::ALL {
            choose_theme(driver, theme).await?;
            let w = driver
                .execute("return document.documentElement.scrollWidth", vec![])
                .await?;
            let w = w.json().as_i64().unwrap_or(i64::MAX);
            screens::guard_reflow(s.file, theme, w)?;
            println!(
                "{}  {}  fits {} px ({w})",
                s.file,
                theme.name(),
                screens::REFLOW_WIDTH
            );
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    dev.execute_cdp_with_params("Emulation.clearDeviceMetricsOverride", json!({}))
        .await?;
    result?;
    Ok(entries)
}

/// Ticks the permanence acknowledgement of a publishing form when it asks for one, presses `button` and waits until the
/// page answers: its title changes, a status line appears, or the page shows `done_text`. A refusal (an alert) fails the run.
async fn submit_publishing(driver: &WebDriver, button: &str, done_text: &str) -> Result<()> {
    let before = driver.title().await?;
    // The full notice (and its box) shows only while the current version is not acknowledged.
    if let Ok(ack) = driver.find(By::Css("input[name=notice_ack]")).await {
        ack.click().await?;
    }
    driver.find(By::Css(button)).await?.click().await?;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let Ok(title) = driver.title().await else {
            continue;
        };
        if let Ok(alert) = driver.find(By::Css("[role=alert]")).await {
            let text = alert.text().await.unwrap_or_default();
            bail!("the form was refused: {text}");
        }
        let body = match driver.find(By::Css("body")).await {
            Ok(b) => b.text().await.unwrap_or_default(),
            Err(_) => continue,
        };
        if title != before
            || driver.find(By::Css("[role=status]")).await.is_ok()
            || (!done_text.is_empty() && body.contains(done_text))
        {
            return wait_ready(driver).await;
        }
    }
    bail!("no answer after pressing {button}");
}

/// Presses the page's own theme switch, which applies and remembers the theme without a reload.
async fn choose_theme(driver: &WebDriver, theme: Theme) -> Result<()> {
    driver
        .find(By::Css(format!(
            "button[data-theme-choice={}]",
            theme.name()
        )))
        .await?
        .click()
        .await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    Ok(())
}

async fn capture(
    driver: &WebDriver,
    base: &str,
    user_id: &str,
    s: &Screen,
    theme: Theme,
    out: &Path,
    phone: &mut bool,
) -> Result<Entry> {
    let file = theme.file(s.file);
    let dev = ChromeDevTools::new(driver.handle.clone());
    if s.width == 390 {
        if !*phone {
            dev.execute_cdp_with_params(
                "Emulation.setDeviceMetricsOverride",
                json!({"width": 390, "height": 844, "deviceScaleFactor": 1, "mobile": true}),
            )
            .await?;
            *phone = true;
        }
    } else {
        if *phone {
            dev.execute_cdp_with_params("Emulation.clearDeviceMetricsOverride", json!({}))
                .await?;
            *phone = false;
        }
        wide_window(driver).await?;
    }
    driver
        .goto(format!("{base}{}", screens::route_now(s.route)))
        .await
        .with_context(|| s.file.to_string())?;
    wait_ready(driver)
        .await
        .with_context(|| s.file.to_string())?;
    set_theme(driver, theme)
        .await
        .with_context(|| file.clone())?;

    match s.action {
        Action::Load => {}
        Action::Flow(_) => bail!("{}: a flow screen is captured by capture_flow", s.file),
        Action::Submit { field, value } => {
            driver.find(By::Id(field)).await?.send_keys(value).await?;
            driver
                .find(By::Css("input[name=notice_ack]"))
                .await?
                .click()
                .await?;
            driver
                .find(By::Css("button[type=submit]"))
                .await?
                .click()
                .await?;
            // The post navigates, so an element read mid-way can go stale: ask again until the answer is in.
            let mut found = false;
            for _ in 0..40 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let Ok(body) = driver.find(By::Css("body")).await else {
                    continue;
                };
                let Ok(text) = body.text().await else {
                    continue;
                };
                if text.contains("cross_origin") {
                    bail!(
                        "{}: the host refused the form post (browser sent Origin null): fix the form-post defect or leave SHOTS_FORMS off",
                        s.file
                    );
                }
                if driver.find(By::Css("[role=alert]")).await.is_ok() {
                    found = true;
                    break;
                }
            }
            if !found {
                bail!("{}: no refusal appeared after the form post", s.file);
            }
            wait_ready(driver).await?;
        }
        Action::Paste { field, value } => {
            let before = driver.title().await?;
            driver.find(By::Id(field)).await?.send_keys(value).await?;
            driver
                .find(By::Css("button[type=submit]"))
                .await?
                .click()
                .await?;
            for _ in 0..40 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                if driver.title().await.is_ok_and(|t| t != before) {
                    break;
                }
            }
            wait_ready(driver).await?;
        }
        Action::Click(selector) => {
            let before = driver.title().await?;
            driver.find(By::Css(selector)).await?.click().await?;
            for _ in 0..40 {
                if driver.title().await? != before {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            wait_ready(driver).await?;
        }
    }

    if let Some(sel) = s.scroll_to {
        driver.find(By::Css(sel)).await?.scroll_into_view().await?;
        driver.execute("window.scrollBy(0, -16)", vec![]).await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let title = driver.title().await?;
    let text = driver.find(By::Css("body")).await?.text().await?;
    screens::guard_page_text(s, user_id, &title, &text)?;
    let png = match s.crop {
        None => driver.screenshot_as_png().await?,
        Some(sel) => band_shot(driver, sel)
            .await
            .with_context(|| format!("{}: cropping to {sel}", s.file))?,
    };
    let height = screens::guard_size(&file, &png, s.width)?;
    std::fs::write(out.join(&file), &png)?;
    Ok(Entry {
        file,
        page: s.page.into(),
        route: s.route.into(),
        persona: s.persona.name().into(),
        theme: theme.name().into(),
        width: s.width,
        height,
        bytes: png.len() as u64,
        sha256: manifest::sha256_hex(&png),
    })
}
