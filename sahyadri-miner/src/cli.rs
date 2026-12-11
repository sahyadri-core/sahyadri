use crate::Error;
use clap::{ArgGroup, Parser};
use log::LevelFilter;
use std::{net::IpAddr, str::FromStr};

#[derive(Debug, Parser)]
#[clap(about, version, author)]
#[clap(group(ArgGroup::new("required")))]
pub struct Opt {
    #[clap(short, long, display_order = 3)]
    /// Enable debug logging level
    pub debug: bool,
    #[clap(short = 'a', long = "mining-address", display_order = 0)]
    /// The Sahyadri address for the miner reward
    pub mining_address: String,
    #[clap(short = 's', long = "sahyadrid-address", default_value = "127.0.0.1", display_order = 1)]
    /// The IP of the sahyadrid instance
    pub sahyadrid_address: String,

    #[clap(long = "devfund", display_order = 6)]
    /// Mine a percentage of the blocks to the Sahyadri devfund [default: Off]
    pub devfund_address: Option<String>,

    #[clap(long = "devfund-percent", default_value = "1", display_order = 7, value_parser = parse_devfund_percent)]
    /// The percentage of blocks to send to the devfund
    pub devfund_percent: u16,

    #[clap(short, long, display_order = 2)]
    /// Sahyadrid port [default: Mainnet = 26110, Testnet = 16210]
    port: Option<u16>,

    #[clap(long = "rpc-cert", value_name = "PATH", display_order = 12)]
    /// PEM certificate used to verify the sahyadrid RPC TLS certificate
    pub rpc_cert: Option<String>,
    #[clap(long = "rpc-auth", value_name = "USER:PASS", display_order = 13)]
    /// RPC Basic-Auth USER:PASS, or @PATH to a protected file containing USER:PASS
    pub rpc_auth: Option<String>,
    #[clap(long = "rpc-domain", value_name = "DNS_NAME", display_order = 14)]
    /// Override TLS certificate DNS name/SNI when it differs from the RPC address
    pub rpc_domain: Option<String>,

    #[clap(long, display_order = 4)]
    /// Use testnet instead of mainnet [default: false]
    testnet: bool,
    #[clap(short = 't', long = "threads", display_order = 5)]
    /// Amount of miner threads to launch [default: number of logical cpus]
    pub num_threads: Option<u16>,
    #[clap(long = "mine-when-not-synced", display_order = 8)]
    /// Mine even when sahyadrid says it is not synced, only useful when passing `--allow-submit-block-when-not-synced` to sahyadrid [default: false]
    pub mine_when_not_synced: bool,
    #[clap(long = "throttle", display_order = 9)]
    /// Throttle (milliseconds) between each pow hash generation (used for development testing)
    pub throttle: Option<u64>,
    #[clap(long = "block-delay-ms", default_value = "0", display_order = 11)]
    /// Delay (milliseconds) after each block submission. Prevents parallel
    /// mergesets in testnet testing that can trigger conflicts (parallel
    /// flash txs from same sender). 0 = no delay (default, production).
    pub block_delay_ms: u64,
    #[clap(long, display_order = 10)]
    /// Output logs in alternative format (same as sahyadrid)
    pub altlogs: bool,
}

fn parse_devfund_percent(s: &str) -> Result<u16, &'static str> {
    let err = "devfund-percent should be --devfund-percent=XX.YY up to 2 numbers after the dot";
    let mut splited = s.split('.');
    let prefix = splited.next().ok_or(err)?;
    // if there's no postfix then it's 0.
    let postfix = splited.next().ok_or(err).unwrap_or("0");
    // error if there's more than a single dot
    if splited.next().is_some() {
        return Err(err);
    };
    // error if there are more than 2 numbers before or after the dot
    if prefix.len() > 2 || postfix.len() > 2 {
        return Err(err);
    }
    let postfix: u16 = postfix.parse().map_err(|_| err)?;
    let prefix: u16 = prefix.parse().map_err(|_| err)?;
    // can't be more than 99.99%,
    if prefix >= 100 || postfix >= 100 {
        return Err(err);
    }
    Ok(prefix * 100 + postfix)
}

impl Opt {
    pub fn process(&mut self) -> Result<(), Error> {
        if self.sahyadrid_address.is_empty() {
            self.sahyadrid_address = "127.0.0.1".to_string();
        }

        let tls_enabled = self.rpc_cert.is_some();
        if self.sahyadrid_address.starts_with("grpc://") {
            if tls_enabled {
                self.sahyadrid_address = self.sahyadrid_address.replacen("grpc://", "https://", 1);
            }
        } else if self.sahyadrid_address.starts_with("http://") {
            if tls_enabled {
                self.sahyadrid_address = self.sahyadrid_address.replacen("http://", "https://", 1);
            }
        } else if !self.sahyadrid_address.starts_with("https://") {
            IpAddr::from_str(&self.sahyadrid_address)?;
            let port = self.port();
            let scheme = if tls_enabled { "https" } else { "grpc" };
            self.sahyadrid_address = format!("{}://{}:{}", scheme, self.sahyadrid_address, port);
        }
        log::info!("Sahyadrid address: {}", self.sahyadrid_address);

        Ok(())
    }

    fn port(&mut self) -> u16 {
        *self.port.get_or_insert(if self.testnet { 16210 } else { 26110 })
    }

    pub fn log_level(&self) -> LevelFilter {
        if self.debug {
            LevelFilter::Debug
        } else {
            LevelFilter::Info
        }
    }
}
