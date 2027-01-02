//! Shared OpenAPI error responses (`application/problem+json`, body [`Problem`]).
//!
//! Every `#[utoipa::path]` lists exactly one of these sets next to its success response, so no
//! route spells a problem response out by hand. Pick the set that matches the handler: reads,
//! lists, creates (no parent to look up), writes (parent or target looked up), deletes.

use utoipa::IntoResponses;

use crate::problem::Problem;

/// The problem answers of one kind of route, for the OpenAPI description: a status, what it says and a name each.
macro_rules! problems {
    ($(#[$doc:meta])* pub enum $name:ident { $($status:literal $says:literal $variant:ident,)+ }) => {
        $(#[$doc])*
        #[derive(Debug, IntoResponses)]
        #[allow(dead_code)] // OpenAPI description only; never constructed.
        pub enum $name {
            $(
                #[response(status = $status, description = $says, content_type = "application/problem+json")]
                $variant(Problem),
            )+
        }
    };
}

problems! {
    /// `GET` of one resource.
    pub enum ReadErrors {
        401 "Missing or invalid org binding" Unauthenticated,
        403 "Email verification required" EmailNotVerified,
        404 "Not found" NotFound,
        503 "Service unavailable" Unavailable,
    }
}

problems! {
    /// `GET` of a collection (paging parameters, optional parent).
    pub enum ListErrors {
        400 "Invalid request" Invalid,
        401 "Missing or invalid org binding" Unauthenticated,
        403 "Email verification required" EmailNotVerified,
        404 "Not found" NotFound,
        503 "Service unavailable" Unavailable,
    }
}

problems! {
    /// `POST` of a top-level resource: no parent to look up, but names can conflict.
    pub enum CreateErrors {
        400 "Invalid request" Invalid,
        401 "Missing or invalid org binding" Unauthenticated,
        403 "Email verification required" EmailNotVerified,
        409 "Conflict" Conflict,
        503 "Service unavailable" Unavailable,
        423 "A workspace hold stops this change; the detail says why" Held,
    }
}

problems! {
    /// `POST` under a parent, and `PATCH`: the target or parent can be missing and names can conflict.
    pub enum WriteErrors {
        400 "Invalid request" Invalid,
        401 "Missing or invalid org binding" Unauthenticated,
        403 "Email verification required" EmailNotVerified,
        404 "Not found" NotFound,
        409 "Conflict" Conflict,
        503 "Service unavailable" Unavailable,
        423 "A workspace hold stops this change; the detail says why" Held,
    }
}

problems! {
    /// `DELETE`: `409` while children still reference the resource.
    pub enum DeleteErrors {
        401 "Missing or invalid org binding" Unauthenticated,
        403 "Email verification required" EmailNotVerified,
        404 "Not found" NotFound,
        409 "Conflict" Conflict,
        503 "Service unavailable" Unavailable,
        423 "A workspace hold stops this change; the detail says why" Held,
    }
}

problems! {
    /// Dev-only org create: there is no org yet, so no `404`, and names are not unique.
    pub enum DevCreateErrors {
        400 "Invalid request" Invalid,
        401 "Missing or invalid org binding" Unauthenticated,
        403 "Email verification required" EmailNotVerified,
        503 "Service unavailable" Unavailable,
    }
}

problems! {
    /// `POST` of a secret version: a raw value body that is size and media-type checked, and a key
    /// service that can be down.
    pub enum VersionWriteErrors {
        400 "Invalid request" Invalid,
        401 "Missing or invalid org binding" Unauthenticated,
        403 "Email verification required" EmailNotVerified,
        404 "Not found" NotFound,
        413 "Request body too large" TooLarge,
        415 "Unsupported media type" UnsupportedMediaType,
        503 "Service or key service unavailable" Unavailable,
        423 "A workspace hold stops this change; the detail says why" Held,
    }
}

problems! {
    /// Internal (service-token) `GET` of one resource.
    pub enum InternalReadErrors {
        401 "Missing or invalid service token or org header" Unauthenticated,
        403 "Email verification required" EmailNotVerified,
        404 "Not found (including another org's secret)" NotFound,
        503 "Service unavailable" Unavailable,
    }
}

problems! {
    /// Internal (service-token) `POST` of a JSON body.
    pub enum InternalWriteErrors {
        400 "Invalid request" Invalid,
        401 "Missing or invalid service token or org header" Unauthenticated,
        403 "Email verification required" EmailNotVerified,
        413 "Request body too large" TooLarge,
        415 "Unsupported media type" UnsupportedMediaType,
        503 "Service unavailable" Unavailable,
        423 "A workspace hold stops this change; the detail says why" Held,
    }
}

problems! {
    /// `POST /v1/agent-tokens`: a credential in the body, so `401` for any bad, unknown or replaced
    /// enrollment secret, and `503` when no signing key is configured.
    pub enum TokenErrors {
        400 "Invalid request" Invalid,
        401 "Invalid, unknown or replaced enrollment secret" Unauthenticated,
        403 "Email verification required" EmailNotVerified,
        413 "Request body too large" TooLarge,
        415 "Unsupported media type" UnsupportedMediaType,
        503 "Service unavailable or token signing not configured" Unavailable,
    }
}
