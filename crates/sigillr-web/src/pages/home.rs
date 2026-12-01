//! `GET /` on the certificate host: a fresh certificate login.

use axum::extract::{Request, State};
use axum::response::Response;
use sigillr_account::Refusal;

use crate::AppState;
use crate::auth::{ocsp_staple, refusal_response, wants_json};
use crate::pages::{presented, see_other};

/// A bound, valid certificate goes to `/me`; a certificate that is not bound goes to
/// `/signup` (after finalising any recovery past its deadline, FEAT-033); every other refusal gets its page (or JSON).
pub async fn index(State(st): State<AppState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let chain = presented(&parts);
    match st
        .login
        .login(chain.as_deref(), ocsp_staple(&parts).as_deref())
        .await
    {
        Ok(_) => see_other("/me"),
        Err(Refusal::NotBound) => {
            // FEAT-033: a new certificate coming back after its recovery's deadline is bound
            // now, not at the finaliser's next tick.
            crate::pages::recover::finalise_due(&st).await;
            match st
                .login
                .login(chain.as_deref(), ocsp_staple(&parts).as_deref())
                .await
            {
                Ok(_) => see_other("/me"),
                Err(Refusal::NotBound) => see_other("/signup"),
                Err(r) => refusal_response(&r, wants_json(&parts)),
            }
        }
        Err(r) => refusal_response(&r, wants_json(&parts)),
    }
}
