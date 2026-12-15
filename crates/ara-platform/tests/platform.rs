use ara_platform::{
    DesiredNetwork, DeviceGeneration, MIN_IPV4_MTU, MIN_IPV6_MTU, MockNetworkReconciler,
    MockTunDevice, NetworkChanged, NetworkReconciler, TunDevice,
};
use ara_proto::PacketBuffer;
use ipnet::IpNet;
use std::{io::ErrorKind, sync::Arc, thread, time::Duration};
use tokio::sync::broadcast::error::TryRecvError;

fn sample_desired(mtu: u16, disable_offload: bool) -> DesiredNetwork {
    DesiredNetwork {
        addresses: vec!["100.64.0.2/10".parse::<IpNet>().unwrap()],
        routes: vec!["100.64.0.0/10".parse::<IpNet>().unwrap()],
        mtu,
        disable_offload,
    }
}

#[test]
fn mock_tun_batch_io_respects_mtu_backpressure_and_partial_progress() {
    let tun = MockTunDevice::new(DeviceGeneration::INITIAL, 1400, 2);
    assert_eq!(tun.generation(), DeviceGeneration(1));
    assert_eq!(tun.mtu(), 1400);

    let mut empty_out: [PacketBuffer; 0] = [];
    assert_eq!(tun.recv_batch(&mut empty_out).unwrap(), 0);
    assert_eq!(tun.send_batch(&[]).unwrap(), 0);

    let p1 = PacketBuffer::from_static(b"ipv4-packet-1");
    let p2 = PacketBuffer::from_static(b"ipv4-packet-2");
    let p3 = PacketBuffer::from_static(b"ipv4-packet-3");
    let oversized = PacketBuffer::from(vec![0x45; 1401]);

    assert_eq!(
        tun.push_inbound(PacketBuffer::new()).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        tun.push_inbound(oversized.clone()).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );

    tun.push_inbound(p1.clone()).unwrap();
    tun.push_inbound(p2.clone()).unwrap();
    assert_eq!(
        tun.push_inbound(p3.clone()).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );

    let mut recv_one = [PacketBuffer::new(); 1];
    assert_eq!(tun.recv_batch(&mut recv_one).unwrap(), 1);
    assert_eq!(recv_one[0], p1);

    tun.push_inbound(p3.clone()).unwrap();
    let mut recv_many = [const { PacketBuffer::new() }; 4];
    assert_eq!(tun.recv_batch(&mut recv_many).unwrap(), 2);
    assert_eq!(&recv_many[..2], &[p2, p3]);

    assert_eq!(
        tun.send_batch(&[PacketBuffer::new()]).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        tun.send_batch(std::slice::from_ref(&oversized))
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );

    let out_a = PacketBuffer::from_static(b"out-a");
    let out_b = PacketBuffer::from_static(b"out-b");
    let out_c = PacketBuffer::from_static(b"out-c");
    assert_eq!(
        tun.send_batch(&[out_a.clone(), out_b.clone(), out_c.clone()])
            .unwrap(),
        2
    );
    assert_eq!(
        tun.send_batch(std::slice::from_ref(&out_c))
            .unwrap_err()
            .kind(),
        ErrorKind::WouldBlock
    );
    assert_eq!(tun.pop_outbound(), Some(out_a));
    assert_eq!(tun.send_batch(&[out_c.clone(), oversized]).unwrap(), 1);
    assert_eq!(tun.pop_outbound(), Some(out_b));
    assert_eq!(tun.pop_outbound(), Some(out_c));
    assert_eq!(tun.pop_outbound(), None);
}

#[test]
fn interrupt_wakes_blocked_recv_batch_and_rejects_subsequent_io() {
    let tun = Arc::new(MockTunDevice::new(DeviceGeneration::INITIAL, 1280, 4));
    let reader_tun = Arc::clone(&tun);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();

    let handle = thread::spawn(move || {
        let mut slots = [const { PacketBuffer::new() }; 2];
        ready_tx.send(()).unwrap();
        reader_tun.recv_batch(&mut slots)
    });

    ready_rx.recv().unwrap();
    thread::sleep(Duration::from_millis(10));
    tun.interrupt().unwrap();

    let err = handle.join().unwrap().unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Interrupted);
    assert!(tun.is_interrupted());
    assert_eq!(tun.recv_batch(&mut []).unwrap(), 0);
    assert_eq!(tun.send_batch(&[]).unwrap(), 0);

    let mut slots = [PacketBuffer::new(); 1];
    assert_eq!(
        tun.recv_batch(&mut slots).unwrap_err().kind(),
        ErrorKind::Interrupted
    );
    assert_eq!(
        tun.send_batch(&[PacketBuffer::from_static(b"x")])
            .unwrap_err()
            .kind(),
        ErrorKind::Interrupted
    );
}

#[test]
fn reconciler_converges_idempotently_and_bumps_generation_only_on_replacement() {
    let mut reconciler = MockNetworkReconciler::new(4);
    let mut events = reconciler.observe();
    assert_eq!(events.try_recv(), Err(TryRecvError::Empty));

    let bad_v4 = sample_desired(MIN_IPV4_MTU - 1, false);
    assert_eq!(
        reconciler.reconcile(&bad_v4).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert!(reconciler.device().is_none());

    let desired = sample_desired(1420, false);
    let gen1 = reconciler.reconcile(&desired).unwrap();
    assert_eq!(gen1, DeviceGeneration(1));
    let dev1 = reconciler.device().unwrap();
    assert_eq!(dev1.mtu(), 1420);

    // Idempotent reconcile with reordered/duplicate routes preserves DeviceGeneration.
    let mut same_semantics = desired.clone();
    same_semantics
        .routes
        .push("100.64.0.5/10".parse::<IpNet>().unwrap());
    assert_eq!(reconciler.reconcile(&same_semantics).unwrap(), gen1);
    assert!(!dev1.is_interrupted());
    assert_eq!(reconciler.applied().unwrap().routes.len(), 1);

    // In-place MTU and IPv6 route update validates IPv6 minimum MTU without replacing the device.
    let mut bad_v6 = desired.clone();
    bad_v6.routes.push("fd00::/64".parse::<IpNet>().unwrap());
    bad_v6.mtu = MIN_IPV6_MTU - 1;
    assert_eq!(
        reconciler.reconcile(&bad_v6).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(dev1.mtu(), 1420);

    let mut valid_v6 = bad_v6;
    valid_v6.mtu = 1380;
    assert_eq!(reconciler.reconcile(&valid_v6).unwrap(), gen1);
    assert_eq!(dev1.mtu(), 1380);

    // Offload toggle requires device replacement and interrupts old generation.
    let mut offload_disabled = valid_v6.clone();
    offload_disabled.disable_offload = true;
    let gen2 = reconciler.reconcile(&offload_disabled).unwrap();
    assert_eq!(gen2, DeviceGeneration(2));
    assert!(dev1.is_interrupted());
    let dev2 = reconciler.device().unwrap();
    assert!(!dev2.is_interrupted());
    assert_eq!(dev2.generation(), gen2);

    // Host DeviceLost notification interrupts current device and advances to generation 3 on repair.
    reconciler.notify(NetworkChanged::Route);
    reconciler.notify(NetworkChanged::DeviceLost);
    assert_eq!(events.try_recv(), Ok(NetworkChanged::Route));
    assert_eq!(events.try_recv(), Ok(NetworkChanged::DeviceLost));
    assert!(dev2.is_interrupted());

    let gen3 = reconciler.reconcile(&offload_disabled).unwrap();
    assert_eq!(gen3, DeviceGeneration(3));
    assert!(!reconciler.device().unwrap().is_interrupted());
}
