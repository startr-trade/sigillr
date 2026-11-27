//! `Service` as the source of `/readyz` (FEAT-021).

use sigillr_api::health::{Readiness, ReadinessSource, async_trait};

use crate::service::Service;

#[async_trait]
impl ReadinessSource for Service {
    async fn readiness(&self) -> Readiness {
        Service::readiness(self).await
    }
}
