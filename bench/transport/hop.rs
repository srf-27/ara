//! One bounded, loopback-only ciphertext hop per shaped path. No packet spawns.
use std::{collections::VecDeque, net::SocketAddr, time::Duration};
use tokio::{
    net::UdpSocket,
    sync::oneshot,
    task::JoinHandle,
    time::{Instant, sleep_until},
};

#[derive(Default)]
pub struct Counters {
    pub forwarded: usize,
    pub dropped: usize,
    pub peak: usize,
}

pub struct Hop {
    pub addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<Counters>,
}

impl Hop {
    pub async fn open(ends: [SocketAddr; 2], mtu: u16, rtt_ms: u64) -> Self {
        assert!(ends.iter().all(|e| e.ip().is_loopback()));
        assert_ne!(ends[0], ends[1]);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let (stop, mut stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let delay = Duration::from_micros(500 * rtt_ms);
            let mut queue: VecDeque<(Instant, SocketAddr, Vec<u8>)> = VecDeque::new();
            let mut counters = Counters::default();
            let mut buf = vec![0; 65535];
            loop {
                let due = queue.front().map(|p| p.0).unwrap_or_else(Instant::now);
                tokio::select! {
                    biased;
                    _=&mut stopped=>return counters,
                    _=sleep_until(due),if !queue.is_empty()=>{
                        let (_,to,packet)=queue.pop_front().unwrap();
                        socket.send_to(&packet,to).await.unwrap();
                        counters.forwarded+=1;
                        counters.peak=counters.peak.max(packet.len());
                    }
                    result=socket.recv_from(&mut buf),if queue.len()<64=>{
                        let (n,from)=result.unwrap();
                        let Some(i)=ends.iter().position(|addr|*addr==from) else {continue};
                        if n>usize::from(mtu) {counters.dropped+=1;continue}
                        queue.push_back((Instant::now()+delay,ends[1-i],buf[..n].to_vec()));
                    }
                }
            }
        });
        Self { addr, stop, task }
    }

    pub async fn stop(self) -> Counters {
        let _ = self.stop.send(());
        self.task.await.unwrap()
    }
}
