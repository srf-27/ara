use ara_identity::sign_relay;
use ara_proto::{ErrorCode, RelayHeader};
use ara_relay::{MAX_FRAME, Relay, VerifiedRoute};
use std::{
    net::SocketAddr,
    num::NonZeroU32,
    time::{Duration, Instant},
};

fn frame(counter: u32, bytes: usize) -> Vec<u8> {
    let payload = vec![3; bytes - RelayHeader::LEN];
    [
        sign_relay(&[1; 32], 1, counter, &payload)
            .encode()
            .as_slice(),
        &payload,
    ]
    .concat()
}

#[test]
fn wire_budget_refills_on_the_same_clock_as_route_expiry() {
    let start = Instant::now();
    let source = SocketAddr::from(([127, 0, 0, 1], 4001));
    let destination = SocketAddr::from(([127, 0, 0, 1], 4002));
    let mut relay = Relay::new(
        vec![VerifiedRoute {
            source,
            destination,
            incoming_handle: 1,
            incoming_key: [1; 32],
            outgoing_handle: 2,
            outgoing_key: [2; 32],
        }],
        NonZeroU32::new(MAX_FRAME as u32).unwrap(),
        start,
    )
    .unwrap();
    assert_eq!(
        relay.forward(source, &mut frame(0, MAX_FRAME), start),
        Ok(destination)
    );
    let half = start + Duration::from_millis(500);
    assert_eq!(
        relay.forward(source, &mut frame(1, MAX_FRAME / 2 + 1), half),
        Err(ErrorCode::Busy)
    );
    assert_eq!(
        relay.forward(source, &mut frame(2, MAX_FRAME / 2), half),
        Ok(destination)
    );
}
