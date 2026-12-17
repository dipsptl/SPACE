use axum::{
    Extension, Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use pplx_space_accounts::OrgId;
use pplx_space_public_api::{
    IdempotencyKey, OperationId, PublicSandboxId, PublicVolumeId, RequestFingerprint,
    routes as native,
};
use pplx_space_public_api_http::PublicJson;
use pplx_space_tenant_http::Tenant;
use serde::{Deserialize, Serialize};
use std::{future::Future, pin::Pin};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use super::error::PublicApiError;
use crate::{
    middleware::auth::{AuthFederatedOwner, AuthOrg},
    public_operations::HttpOperationMethod,
    routes::{AppState, mirror},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateVolumeRequest {
    pub limit_mib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeRecord {
    pub id: PublicVolumeId,
    pub org_id: OrgId,
    // Caller-supplied attribution only; ownership and replay use the effective org.
    pub tenant_id: Option<Uuid>,
    pub created_by: Option<String>,
    pub limit_mib: u64,
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeAccess {
    Write,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VolumeAttachment {
    pub sandbox_id: PublicSandboxId,
    pub path: String,
    pub subpath: Option<String>,
    pub access: VolumeAccess,
    pub operation_id: OperationId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeFailureReason {
    DeviceAttachFailed,
    MountFailed,
    AttachOutcomeUnknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeState {
    Available {
        latest_operation_id: Option<OperationId>,
    },
    Attaching {
        latest_operation_id: OperationId,
        attachments: Vec<VolumeAttachment>,
    },
    Attached {
        latest_operation_id: OperationId,
        attachments: Vec<VolumeAttachment>,
    },
    FailedBound {
        latest_operation_id: OperationId,
        attachments: Vec<VolumeAttachment>,
        failure_reason: VolumeFailureReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredVolume {
    pub record: VolumeRecord,
    pub state: VolumeState,
}

impl StoredVolume {
    pub fn expired_at(&self, now: OffsetDateTime) -> bool {
        matches!(self.state, VolumeState::Available { .. })
            && now - self.record.created_at >= time::Duration::days(30)
    }

    fn visible_at(&self, org_id: OrgId, id: PublicVolumeId, now: OffsetDateTime) -> bool {
        self.record.org_id == org_id && self.record.id == id && !self.expired_at(now)
    }

    /// Check the locked record before removing it, never a prior GET result.
    pub fn check_delete(
        &self,
        org_id: OrgId,
        id: PublicVolumeId,
        now: OffsetDateTime,
    ) -> Result<(), DeleteVolumeError> {
        if !self.visible_at(org_id, id, now) {
            return Err(DeleteVolumeError::NotFound);
        }
        match self.state {
            VolumeState::Available { .. } => Ok(()),
            VolumeState::Attaching { .. }
            | VolumeState::Attached { .. }
            | VolumeState::FailedBound { .. } => Err(DeleteVolumeError::InUse),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum VolumeStatus {
    Available,
    Attaching,
    Attached,
    FailedBound,
}

#[derive(Debug, Serialize)]
struct VolumeResponse {
    id: PublicVolumeId,
    created_by: Option<String>,
    limit_mib: u64,
    lifetime: &'static str,
    state: VolumeStatus,
    failure_reason: Option<VolumeFailureReason>,
    latest_operation_id: Option<OperationId>,
    created_at: String,
    attachments: Vec<VolumeAttachment>,
}

impl VolumeResponse {
    fn from_record(record: VolumeRecord, state: VolumeState) -> Result<Self, PublicApiError> {
        let (state, latest_operation_id, failure_reason, attachments) = match state {
            VolumeState::Available {
                latest_operation_id,
            } => (
                VolumeStatus::Available,
                latest_operation_id,
                None,
                Vec::new(),
            ),
            VolumeState::Attaching {
                latest_operation_id,
                attachments,
            } => (
                VolumeStatus::Attaching,
                Some(latest_operation_id),
                None,
                attachments,
            ),
            VolumeState::Attached {
                latest_operation_id,
                attachments,
            } => (
                VolumeStatus::Attached,
                Some(latest_operation_id),
                None,
                attachments,
            ),
            VolumeState::FailedBound {
                latest_operation_id,
                attachments,
                failure_reason,
            } => (
                VolumeStatus::FailedBound,
                Some(latest_operation_id),
                Some(failure_reason),
                attachments,
            ),
        };
        let created_at = record
            .created_at
            .format(&Rfc3339)
            .map_err(|_| PublicApiError::internal())?;
        Ok(Self {
            id: record.id,
            created_by: record.created_by,
            limit_mib: record.limit_mib,
            lifetime: "sandbox",
            state,
            failure_reason,
            latest_operation_id,
            created_at,
            attachments,
        })
    }
}

#[derive(Debug, Clone)]
pub struct CreateVolumeStoreInput {
    pub org_id: OrgId,
    pub tenant: Tenant,
    pub method: &'static str,
    pub path: &'static str,
    pub idempotency_key: IdempotencyKey,
    pub request_fingerprint: RequestFingerprint,
    pub created_by: Option<String>,
    pub limit_mib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VolumeStoreError {
    IdempotencyConflict,
    ServiceUnavailable,
}

#[derive(Debug, thiserror::Error)]
#[error("volume service temporarily unavailable")]
pub struct VolumeUnavailable;

#[derive(Debug, thiserror::Error)]
pub enum DeleteVolumeError {
    #[error("volume not found")]
    NotFound,
    #[error("volume is already reserved or attached")]
    InUse,
    #[error(transparent)]
    Unavailable(#[from] VolumeUnavailable),
}

pub type VolumeStoreFuture<'a, T = VolumeRecord, E = VolumeStoreError> =
    Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>;

pub trait VolumeStore: Send + Sync {
    fn create_volume(&self, input: CreateVolumeStoreInput) -> VolumeStoreFuture<'_>;

    fn get_volume(
        &self,
        org_id: OrgId,
        volume_id: PublicVolumeId,
    ) -> VolumeStoreFuture<'_, Option<StoredVolume>, VolumeUnavailable>;

    /// The org-scoped lookup, [`StoredVolume::check_delete`] and removal
    /// must be atomic with respect to attachment, expiry and other deletes.
    /// Preserve the original create response for idempotent retries.
    fn delete_available_volume(
        &self,
        org_id: OrgId,
        volume_id: PublicVolumeId,
    ) -> VolumeStoreFuture<'_, (), DeleteVolumeError>;
}

fn volume_store(state: &AppState) -> Result<&dyn VolumeStore, PublicApiError> {
    state
        .volume_store
        .as_deref()
        .ok_or_else(|| PublicApiError::not_found("route not found"))
}

fn volume_not_found() -> PublicApiError {
    PublicApiError::not_found("Resource not found.")
}

fn parse_volume_id(raw: &str) -> Result<PublicVolumeId, PublicApiError> {
    raw.parse()
        .map_err(|_| PublicApiError::bad_request("invalid volume id"))
}

pub(super) async fn get_volume(
    State(state): State<AppState>,
    Extension(AuthOrg(org)): Extension<AuthOrg>,
    Path(raw): Path<String>,
) -> Result<impl IntoResponse, PublicApiError> {
    let id = parse_volume_id(&raw)?;
    let store = volume_store(&state)?;
    let volume = store
        .get_volume(org.id, id)
        .await
        .map_err(|_| PublicApiError::service_unavailable("Storage temporarily unavailable."))?
        .filter(|volume| volume.visible_at(org.id, id, OffsetDateTime::now_utc()))
        .ok_or_else(volume_not_found)?;
    Ok(Json(VolumeResponse::from_record(
        volume.record,
        volume.state,
    )?))
}

pub(super) async fn delete_volume(
    State(state): State<AppState>,
    Extension(AuthOrg(org)): Extension<AuthOrg>,
    Path(raw): Path<String>,
) -> Result<StatusCode, PublicApiError> {
    let id = parse_volume_id(&raw)?;
    let store = volume_store(&state)?;
    match store.delete_available_volume(org.id, id).await {
        Ok(()) => Ok(StatusCode::NO_CONTENT),
        Err(DeleteVolumeError::NotFound) => Err(volume_not_found()),
        Err(DeleteVolumeError::InUse) => Err(PublicApiError::conflict_with_reason(
            "Volume is already reserved or attached.",
            "volume_in_use",
        )),
        Err(DeleteVolumeError::Unavailable(_)) => Err(PublicApiError::service_unavailable(
            "Storage temporarily unavailable.",
        )),
    }
}

pub(super) async fn create_volume(
    State(state): State<AppState>,
    Extension(AuthOrg(org)): Extension<AuthOrg>,
    Extension(tenant): Extension<Tenant>,
    federated_owner: Option<Extension<AuthFederatedOwner>>,
    headers: HeaderMap,
    PublicJson(body): PublicJson<CreateVolumeRequest>,
) -> Result<impl IntoResponse, PublicApiError> {
    if body.limit_mib == 0 {
        return Err(PublicApiError::bad_request("Size must be positive."));
    }

    let idempotency_key = mirror::idempotency_key(&headers)?;
    let store = volume_store(&state)?;

    let created_by =
        federated_owner.map(|Extension(AuthFederatedOwner(owner))| owner.subject_id.to_string());

    let input = CreateVolumeStoreInput {
        org_id: org.id,
        tenant,
        method: HttpOperationMethod::Post.as_str(),
        path: native::CREATE_VOLUME.path(),
        idempotency_key,
        request_fingerprint: super::sandboxes::request_fingerprint(&body)?,
        created_by,
        limit_mib: body.limit_mib,
    };

    match store.create_volume(input).await {
        Ok(record) => Ok((
            StatusCode::CREATED,
            Json(VolumeResponse::from_record(
                record,
                VolumeState::Available {
                    latest_operation_id: None,
                },
            )?),
        )),
        Err(VolumeStoreError::IdempotencyConflict) => Err(PublicApiError::idempotency_conflict(
            "Idempotency-Key was already used with a different request payload",
        )),
        Err(VolumeStoreError::ServiceUnavailable) => Err(PublicApiError::service_unavailable(
            "volume service temporarily unavailable",
        )),
    }
}

#[cfg(test)]
pub(super) mod tests;
