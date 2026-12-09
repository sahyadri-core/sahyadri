// Example of simple grpc client to connect with Sahyadri node and collect some node and network basic data

use sahyadri_grpc_client::GrpcClient;
use sahyadri_rpc_core::RpcResult;
use sahyadri_rpc_core::notify::mode::NotificationMode;
use sahyadri_rpc_core::{GetSahyadriDagInfoResponse, GetServerInfoResponse, api::rpc::RpcApi};
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match check_node_status().await {
        Ok(_) => {
            println!("Well done! You successfully completed your first client connection to Sahyadri node!");
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("An error occurred: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn check_node_status() -> RpcResult<()> {
    let url = "grpc://127.0.0.1:27113".to_string();

    let client =
        GrpcClient::connect_with_args(NotificationMode::Direct, url, None, false, None, false, Some(500_000), Default::default())
            .await
            .unwrap();

    // Retrieve and show Sahyadri node information
    let GetServerInfoResponse { is_synced, server_version, network_id, has_registry_unit_index, .. } =
        client.get_server_info().await?;

    println!("Node version: {server_version}");
    println!("Network: {network_id}");
    println!("Node is synced: {is_synced}");
    println!("Node is indexing REGISTRY_UNITs: {has_registry_unit_index}");

    // Retrieve and show Sahyadri network information
    let GetSahyadriDagInfoResponse {
        block_count,
        header_count,
        tip_hashes,
        difficulty,
        past_median_time,
        virtual_parent_hashes,
        pruning_point_hash,
        virtual_daa_score,
        sink,
        ..
    } = client.get_sahyadri_dag_info().await?;

    println!("Block count: {block_count}");
    println!("Header count: {header_count}");
    println!("Tip hashes:");
    for tip_hash in tip_hashes {
        println!("{tip_hash}");
    }
    println!("Difficulty: {difficulty}");
    println!("Past median time: {past_median_time}");
    println!("Virtual parent hashes:");
    for virtual_parent_hash in virtual_parent_hashes.clone() {
        println!("{virtual_parent_hash}");
    }
    println!("Pruning point hash: {pruning_point_hash}");
    println!("Virtual DAA score: {virtual_daa_score}");
    println!("Sink: {sink}");

    // Disconnect client from Sahyadri node
    client.disconnect().await?;

    // Return function result
    Ok(())
}
