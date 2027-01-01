//! Start directly in the 2026-07-28 lifecycle. Pass every request to the SDK
//! with its own metadata and no connection-scoped client identity.
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        ClientNotification, ClientRequest, InitializeResultMethod, ProtocolVersion, ServerConfig,
        ServerResult,
    },
    service::{NotificationContext, RequestContext, Service},
};
use std::borrow::Cow;
use tokio::sync::Semaphore;

pub struct Stateless<T>(pub T, pub Semaphore);

impl<T: ServerHandler> Service<RoleServer> for Stateless<T> {
    fn get_info(&self) -> ServerConfig {
        ServerHandler::get_info(&self.0)
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        ServerHandler::supported_protocol_versions(&self.0)
    }

    async fn handle_request(
        &self,
        request: ClientRequest,
        context: RequestContext<RoleServer>,
    ) -> Result<ServerResult, ErrorData> {
        if matches!(request, ClientRequest::InitializeRequest(_)) {
            return Err(ErrorData::method_not_found::<InitializeResultMethod>());
        }
        // serve_directly also supports legacy peers. Require a version here,
        // then let rmcp validate the version and capabilities on every call.
        if context.meta.protocol_version().is_none() {
            return Err(ErrorData::invalid_params(
                "missing per-request protocolVersion",
                None,
            ));
        }
        let _permit = if let ClientRequest::SubscriptionsListenRequest(req) = &request {
            if req
                .params
                .notifications
                .resource_subscriptions
                .as_ref()
                .is_some_and(|u| u.len() > 8)
            {
                return Err(ErrorData::invalid_params(
                    "at most eight resource URIs per subscription",
                    None,
                ));
            }
            Some(
                self.1
                    .try_acquire()
                    .map_err(|_| ErrorData::internal_error("subscription limit", None))?,
            )
        } else {
            None
        };
        let mut response = self.0.handle_request(request, context).await?;
        let meta = match &mut response {
            ServerResult::CallToolResult(r) => &mut r.meta,
            ServerResult::ListToolsResult(r) => &mut r.meta,
            ServerResult::ListResourcesResult(r) => &mut r.meta,
            ServerResult::ListResourceTemplatesResult(r) => &mut r.meta,
            ServerResult::ReadResourceResult(r) => &mut r.meta,
            // Discovery already includes the implementation descriptor.
            _ => return Ok(response),
        };
        meta.get_or_insert_default().insert(
            "io.modelcontextprotocol/serverInfo".into(),
            serde_json::json!(self.get_info().server_info),
        );
        Ok(response)
    }

    async fn handle_notification(
        &self,
        notification: ClientNotification,
        context: NotificationContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        self.0.handle_notification(notification, context).await
    }
}
