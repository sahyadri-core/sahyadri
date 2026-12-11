use crate::{
    miner::MinerManager,
    proto::{
        rpc_client::RpcClient,
        sahyadrid_request::Payload as ReqPayload,
        sahyadrid_response::Payload as ResPayload,
        GetBlockTemplateRequestMessage, GetInfoRequestMessage, RpcNotifyCommand, SahyadridRequest,
        SahyadridResponse, NotifyNewBlockTemplateRequestMessage,
    },
    Error, ShutdownHandler,
};
use log::{error, info, warn};
use tokio::sync::mpsc::{self, error::SendError, Sender};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{transport::Channel as TonicChannel, Streaming};
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint};

static EXTRA_DATA: &str = concat!(env!("CARGO_PKG_VERSION"));

#[derive(Clone)]
struct RpcAuthInterceptor {
    authorization: Option<String>,
}

impl tonic::service::Interceptor for RpcAuthInterceptor {
    fn call(
        &mut self,
        mut request: tonic::Request<()>,
    ) -> Result<tonic::Request<()>, tonic::Status> {
        if let Some(authorization) = &self.authorization {
            let value = authorization
                .parse()
                .map_err(|_| tonic::Status::internal("invalid RPC authorization metadata"))?;
            request.metadata_mut().insert("authorization", value);
        }
        Ok(request)
    }
}

type AuthenticatedRpcClient =
    tonic::service::interceptor::InterceptedService<TonicChannel, RpcAuthInterceptor>;

#[allow(dead_code)]
pub struct SahyadridHandler {
    client: RpcClient<AuthenticatedRpcClient>,
    pub send_channel: Sender<SahyadridRequest>,
    stream: Streaming<SahyadridResponse>,
    miner_address: String,
    mine_when_not_synced: bool,
    devfund_address: Option<String>,
    devfund_percent: u16,
    block_template_ctr: u64,
    next_id: u64,
}

impl SahyadridHandler {
    pub async fn connect<D>(
        address: D,
        miner_address: String,
        mine_when_not_synced: bool,
        rpc_cert: Option<String>,
        rpc_auth: Option<String>,
        rpc_domain: Option<String>,
    ) -> Result<Self, Error>
    where
        D: TryInto<Endpoint>,
        D::Error: Into<Error>,
    {
        let mut endpoint: Endpoint = address.try_into().map_err(Into::<Error>::into)?;

        if let Some(cert_path) = rpc_cert.as_deref() {
            let cert_pem = std::fs::read(cert_path).map_err(|error| {
                tonic::Status::internal(format!("cannot read RPC CA certificate {cert_path}: {error}"))
            })?;
            let mut tls = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(cert_pem));
            if let Some(domain) = rpc_domain.filter(|value| !value.trim().is_empty()) {
                tls = tls.domain_name(domain);
            }
            endpoint = endpoint.tls_config(tls)?;
        }

        let channel = endpoint.connect().await?;
        let credentials = match rpc_auth {
            Some(value) if value.starts_with('@') => {
                let path = &value[1..];
                Some(std::fs::read_to_string(path).map_err(|error| {
                    tonic::Status::internal(format!("cannot read RPC auth file {path}: {error}"))
                })?.trim().to_owned())
            }
            other => other,
        };
        let authorization = credentials.map(|credentials| {
            use base64::Engine;
            let encoded = base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes());
            format!("Basic {encoded}")
        });
        let mut client = RpcClient::with_interceptor(
            channel,
            RpcAuthInterceptor { authorization },
        );
        let (send_channel, recv) = mpsc::channel(3);

        let stream = client.message_stream(ReceiverStream::new(recv)).await?.into_inner();

        let mut handler = Self {
            client,
            send_channel,
            stream,
            miner_address,
            mine_when_not_synced,
            devfund_address: None,
            devfund_percent: 0,
            block_template_ctr: 0,
            next_id: 1,
        };

        // Send initial GetInfo
        handler
            .send_channel
            .send(SahyadridRequest {
                id: handler.next_id,
                payload: Some(ReqPayload::GetInfoRequest(GetInfoRequestMessage {})),
            })
            .await?;
        handler.next_id += 1;

        // Request initial block template
        handler
            .send_channel
            .send(SahyadridRequest {
                id: handler.next_id,
                payload: Some(ReqPayload::GetBlockTemplateRequest(GetBlockTemplateRequestMessage {
                    pay_address: handler.miner_address.clone(),
                    extra_data: EXTRA_DATA.into(),
                })),
            })
            .await?;
        handler.next_id += 1;

        Ok(handler)
    }

    pub fn add_devfund(&mut self, address: String, percent: u16) {
        self.devfund_address = Some(address);
        self.devfund_percent = percent;
    }

    pub async fn client_send(
        &mut self,
        payload: ReqPayload,
    ) -> Result<(), SendError<SahyadridRequest>> {
        let id = self.next_id;
        self.next_id += 1;
        self.send_channel.send(SahyadridRequest { id, payload: Some(payload) }).await
    }

    pub async fn client_get_block_template(&mut self) -> Result<(), SendError<SahyadridRequest>> {
        let pay_address = match &self.devfund_address {
            Some(devfund_address) if (self.block_template_ctr % 10_000) as u16 <= self.devfund_percent => {
                devfund_address.clone()
            }
            _ => self.miner_address.clone(),
        };
        self.block_template_ctr += 1;
        self.client_send(ReqPayload::GetBlockTemplateRequest(GetBlockTemplateRequestMessage {
            pay_address,
            extra_data: EXTRA_DATA.into(),
        }))
        .await
    }

    pub async fn client_notify_new_block_template(
        &mut self,
    ) -> Result<(), SendError<SahyadridRequest>> {
        self.client_send(ReqPayload::NotifyNewBlockTemplateRequest(NotifyNewBlockTemplateRequestMessage {
            command: RpcNotifyCommand::NotifyStart as i32,
        }))
        .await
    }

    pub async fn listen(
        &mut self,
        miner: &mut MinerManager,
        shutdown: ShutdownHandler,
    ) -> Result<(), Error> {
        while let Some(msg) = self.stream.message().await? {
            if shutdown.is_shutdown() {
                break;
            }
            match msg.payload {
                Some(payload) => self.handle_message(payload, miner).await?,
                None => warn!("sahyadrid response payload is empty"),
            }
        }
        Ok(())
    }

    async fn handle_message(
        &mut self,
        msg: ResPayload,
        miner: &mut MinerManager,
    ) -> Result<(), Error> {
        match msg {
            ResPayload::NewBlockTemplateNotification(_) => self.client_get_block_template().await?,
            ResPayload::GetBlockTemplateResponse(template) => {
                match (template.block, template.is_synced, template.error) {
                    (Some(b), true, None) => miner.process_block(Some(b))?,
                    (Some(b), false, None) if self.mine_when_not_synced => miner.process_block(Some(b))?,
                    (_, false, None) => miner.process_block(None)?,
                    (_, _, Some(e)) => warn!("GetTemplate returned with an error: {:?}", e),
                    (None, true, None) => error!("No block and No Error!"),
                }
            }
            ResPayload::SubmitBlockResponse(res) => match res.error {
                None => info!("Block submitted successfully!"),
                Some(e) => warn!("Failed submitting block: {:?}", e),
            },
            ResPayload::GetBlockResponse(msg) => {
                if let Some(e) = msg.error {
                    return Err(e.message.into());
                }
                info!("Get block response: {:?}", msg);
            }
            ResPayload::GetInfoResponse(info) => info!("Sahyadrid version: {}", info.server_version),
            ResPayload::NotifyNewBlockTemplateResponse(res) => match res.error {
                None => info!("Registered for new template notifications"),
                Some(e) => error!("Failed registering for new template notifications: {:?}", e),
            },
            msg => info!("Got unknown msg: {:?}", msg),
        }
        Ok(())
    }
}
