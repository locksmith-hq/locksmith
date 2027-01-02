//! The prologue of every internal route the control plane calls on the gateway, as an extractor: a handler that takes
//! an [`InternalOrg`] runs only for a call [`ControlPlane::admit_internal`] let in.

use axum::extract::FromRequestParts;
use axum::http::{StatusCode, request::Parts};
use uuid::Uuid;

use crate::decrypt::ControlPlane;

/// What an internal route's state knows about who may call it.
pub trait InternalRoute: Send + Sync {
    fn control_plane(&self) -> &ControlPlane;
    /// A fixed-org gateway serves only its own org; the shared gateway serves every org.
    fn fixed_org(&self) -> Option<Uuid>;
}

/// Implements [`InternalRoute`] for a state with the fields `control_plane` and `fixed_org`.
macro_rules! internal_route {
    ($state:ty) => {
        impl $crate::internal_route::InternalRoute for $state {
            fn control_plane(&self) -> &$crate::decrypt::ControlPlane {
                &self.control_plane
            }

            fn fixed_org(&self) -> Option<uuid::Uuid> {
                self.fixed_org
            }
        }
    };
}
pub(crate) use internal_route;

/// The org an admitted call acts for. Name it before the request's body, so nothing of the body is read for anyone else.
#[derive(Clone, Copy)]
pub struct InternalOrg(pub Uuid);

impl<S: InternalRoute> FromRequestParts<S> for InternalOrg {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, StatusCode> {
        state
            .control_plane()
            .admit_internal(state.fixed_org(), &parts.headers)
            .map(Self)
    }
}
