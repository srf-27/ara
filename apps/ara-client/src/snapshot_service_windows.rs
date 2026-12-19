//! Foreground, disconnected Windows C7 snapshot service for one trusted native parent.
//! No network, room, file grants, subscription, or platform mutation is enabled.
use ara_client::ipc::{ReadonlyPipeServer, pipe_name_for_current_user, watch_process_exit};
use std::{
    io::{self, Read, Write},
    thread,
};
use tokio::sync::oneshot;

fn watch_stdin_eof() -> io::Result<oneshot::Receiver<()>> {
    let (tx, rx) = oneshot::channel();
    thread::Builder::new()
        .name("ara-stdin-watch".into())
        .spawn(move || {
            let mut buf = [0u8; 1];
            // Any EOF, error, or unexpected byte ends the foreground service.
            let _ = io::stdin().read(&mut buf);
            let _ = tx.send(());
        })?;
    Ok(rx)
}

pub(crate) fn run(parent_pid: u32) -> io::Result<()> {
    let parent_exited = watch_process_exit(parent_pid)?;
    let pipe_name = pipe_name_for_current_user()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let mut server = {
        let _guard = runtime.enter();
        ReadonlyPipeServer::bind(pipe_name, Some(parent_pid))?
    };

    // Signal readiness to the native parent only after the exclusive pipe instance is bound.
    {
        let mut stdout = io::stdout().lock();
        stdout.write_all(&[0x01])?;
        stdout.flush()?;
    }

    let stdin_closed = watch_stdin_eof()?;
    runtime.block_on(async move {
        tokio::pin!(parent_exited);
        tokio::pin!(stdin_closed);
        loop {
            tokio::select! {
                biased;
                _ = &mut parent_exited => break Ok(()),
                _ = &mut stdin_closed => break Ok(()),
                res = server.accept_one() => {
                    res?;
                }
            }
        }
    })
}
