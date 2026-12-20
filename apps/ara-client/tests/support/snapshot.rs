use ara_proto::{
    ErrorCode,
    ipc::{Body, Command},
};

pub async fn check_capacity(mut exchange: impl AsyncFnMut(u64, Command) -> Body) {
    let first = exchange(1, Command::GetSnapshot(())).await;
    assert!(matches!(&first, Body::Snapshot(s) if s.sequence == 1));
    for id in 2..=4096 {
        assert_eq!(
            exchange(id, Command::DeclineFile(id)).await,
            Body::Error(ErrorCode::Forbidden as i32)
        );
    }
    for (id, command, code) in [
        (4097, Command::GetSnapshot(()), ErrorCode::Busy),
        (4096, Command::DeclineFile(1), ErrorCode::Replay),
        (4096, Command::DeclineFile(4096), ErrorCode::Forbidden),
    ] {
        assert_eq!(exchange(id, command).await, Body::Error(code as i32));
    }
    assert_eq!(exchange(1, Command::GetSnapshot(())).await, first);
}

#[cfg(windows)]
pub async fn raw_rpc(
    pipe_name: &str,
    request_id: u64,
    command: Command,
) -> std::io::Result<(u64, Body)> {
    use ara_proto::{
        VERSION,
        ipc::{Envelope, MAX_RESPONSE_LEN, Request},
    };
    use prost::Message;
    use std::io;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::windows::named_pipe::ClientOptions,
    };

    let mut pipe = ClientOptions::new().open(pipe_name)?;
    let bytes = Envelope {
        version: u32::from(VERSION),
        request_id,
        body: Some(Body::Request(Request {
            command: Some(command),
        })),
    }
    .encode_to_vec();
    pipe.write_u32(bytes.len() as u32).await?;
    pipe.write_all(&bytes).await?;
    pipe.flush().await?;

    let len = pipe.read_u32().await? as usize;
    assert!((1..=MAX_RESPONSE_LEN).contains(&len));
    let mut frame = vec![0u8; len];
    pipe.read_exact(&mut frame).await?;
    Envelope::decode_response(&frame).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
