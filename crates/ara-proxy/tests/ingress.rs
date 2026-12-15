use ara_proto::{ErrorCode, FlowId, IpPacket, PacketBuffer, TrafficClass};
use ara_proxy::{MockProxyIngress, TcpDisposition, TcpSplitIngress};
use std::time::{Duration, Instant};

fn packet() -> IpPacket {
    IpPacket {
        flow_id: FlowId(9),
        class: TrafficClass::Interactive,
        payload: PacketBuffer::from_static(b"packet"),
    }
}

#[test]
fn decisions_do_not_implicitly_queue_the_input() {
    let now = Instant::now();
    let input = packet();
    for disposition in [
        TcpDisposition::Bypass,
        TcpDisposition::Consumed,
        TcpDisposition::Rejected(ErrorCode::Forbidden),
    ] {
        let mut mock = MockProxyIngress {
            disposition,
            output: None,
        };
        let ingress: &mut dyn TcpSplitIngress = &mut mock;
        assert_eq!(ingress.ingest(&input, now), disposition);
        assert_eq!(ingress.next_deadline(), None);
        assert_eq!(ingress.poll(now), None);
    }
}

#[test]
fn polling_delivers_once_at_the_deadline_without_sleeping() {
    let now = Instant::now();
    let due = now + Duration::from_millis(1);
    let mut mock = MockProxyIngress {
        disposition: TcpDisposition::Consumed,
        output: Some((due, packet())),
    };
    assert_eq!(mock.poll(now), None);
    assert_eq!(mock.next_deadline(), Some(due));
    assert_eq!(mock.poll(due), Some(packet()));
    assert_eq!(mock.next_deadline(), None);
    assert_eq!(mock.poll(due), None);
}
