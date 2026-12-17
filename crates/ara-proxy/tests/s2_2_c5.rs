//! Single-flow, synthetic, authenticated loopback only. Not a production or native gate.
#[path = "../../../bench/transport/fragments.rs"]
mod fragments;
#[path = "../../../bench/transport/loss_link.rs"]
mod link;
#[path = "../../../bench/transport/quic.rs"]
mod quic;

#[path = "../../../bench/proxy/c5_lab/mod.rs"]
mod c5_lab;
