#![cfg_attr(all(test, feature = "bench"), feature(test))]

use chrono::Local;
use clap::Parser;
use log::{info, warn};
use std::error::Error as StdError;
use std::{
    io::Write,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use crate::{
    cli::Opt, client::SahyadridHandler, miner::MinerManager, target::Uint256,
};

mod cli;
mod client;
mod sahyadrid_messages;
mod miner;
mod pow;
mod swap_rust;
mod target;

pub mod proto {
    #![allow(clippy::derive_partial_eq_without_eq)]
    tonic::include_proto!("sahyadri_wire");
}

pub type Error = Box<dyn StdError + Send + Sync + 'static>;

type Hash = Uint256;

#[derive(Debug, Clone)]
pub struct ShutdownHandler(Arc<AtomicBool>);

pub struct ShutdownOnDrop(ShutdownHandler);

impl ShutdownHandler {
    #[inline(always)]
    pub fn is_shutdown(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn arm(&self) -> ShutdownOnDrop {
        ShutdownOnDrop(self.clone())
    }
}

impl Drop for ShutdownOnDrop {
    fn drop(&mut self) {
        self.0 .0.store(true, Ordering::Release);
    }
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let mut opt: Opt = Opt::parse();
    opt.process()?;

    let mut builder = env_logger::builder();
    builder.filter_level(opt.log_level()).parse_default_env();
    if opt.altlogs {
        builder.format(|buf, record| {
            let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S%.3f%:z");
            writeln!(buf, "{} [{:>5}] {}", timestamp, record.level(), record.args())
        });
    }
    builder.init();

    let throttle = opt.throttle.map(Duration::from_millis);
    let shutdown = ShutdownHandler(Arc::new(AtomicBool::new(false)));
    let _shutdown_when_dropped = shutdown.arm();

    while !shutdown.is_shutdown() {
        let session_result: Result<(), Error> = async {
        let mut client = SahyadridHandler::connect(
            opt.sahyadrid_address.clone(),
            opt.mining_address.clone(),
            opt.mine_when_not_synced,
            opt.rpc_cert.clone(),
            opt.rpc_auth.clone(),
            opt.rpc_domain.clone(),
        )
        .await?;
        if let Some(devfund_address) = &opt.devfund_address {
            client.add_devfund(devfund_address.clone(), opt.devfund_percent);
            info!(
                "devfund enabled, mining {}.{}% of the time to devfund address: {} ",
                opt.devfund_percent / 100,
                opt.devfund_percent % 100,
                devfund_address
            );
        }
        client.client_notify_new_block_template().await?;
        client.client_get_block_template().await?;

        let mut miner_manager =
            MinerManager::new(client.send_channel.clone(), opt.num_threads, throttle, shutdown.clone(), opt.block_delay_ms);
        client.listen(&mut miner_manager, shutdown.clone()).await?;

            Ok(())
        }.await;

        match session_result {
            Ok(()) => warn!("Disconnected from sahyadrid, retrying"),
            Err(error) => warn!("Miner RPC session failed: {}; reconnecting", error),
        }
        if !shutdown.is_shutdown() {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    }
    Ok(())
}
