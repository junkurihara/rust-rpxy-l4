use std::{
  net::{Ipv4Addr, Ipv6Addr},
  time::Duration,
};

/// Default IPv4 listen address
pub const DEFAULT_LISTEN_ADDRESS_V4: Ipv4Addr = Ipv4Addr::UNSPECIFIED; // 0.0.0.0
/// Default IPv6 listen address
pub const DEFAULT_LISTEN_ADDRESS_V6: Ipv6Addr = Ipv6Addr::UNSPECIFIED; // ::

/// TCP backlog size
pub const TCP_BACKLOG: u32 = 1024;

/// TCP timeout to read first few bytes in milliseconds
pub const TCP_PROTOCOL_DETECTION_TIMEOUT_MSEC: u64 = 100;

/// Maximum time to establish a TCP connection to a backend.
pub const TCP_BACKEND_CONNECT_TIMEOUT_MSEC: u64 = 10_000;

/// Maximum bytes requested by one TCP protocol-detection read.
/// The maximum TLSPlaintext payload is 16 KiB = 2^14 bytes.
/// https://datatracker.ietf.org/doc/html/rfc8446#section-5.1
pub const TCP_PROTOCOL_DETECTION_READ_CHUNK_SIZE: usize = 16 * 1024;

/// Maximum cumulative bytes retained while detecting one TCP connection's protocol.
pub const TCP_PROTOCOL_DETECTION_MAX_BYTES_PER_CONNECTION: usize = 128 * 1024;

/// Maximum length of the method token accepted while detecting plaintext HTTP.
/// Longer tokens are not treated as HTTP, so that a stream of token characters falls back to other protocols
/// without waiting for the detection timeout. It leaves headroom over the method names in practical use.
pub const TCP_PROTOCOL_DETECTION_HTTP_METHOD_MAX_LEN: usize = 32;

#[cfg(feature = "proxy-protocol")]
/// Timeout for reading the inbound PROXY protocol header in milliseconds.
/// Separate from TCP_PROTOCOL_DETECTION_TIMEOUT_MSEC (100ms) because the PROXY
/// header read may involve network latency from the upstream proxy.
pub const TCP_PROXY_HEADER_READ_TIMEOUT_MSEC: u64 = 50;

/// UDP buffer size, theoretical limit is 65535 bytes in IPv4
/// But the practical limit is, due to the MTU, less than 1500 bytes.
pub const UDP_BUFFER_SIZE: usize = 65536;

/// UDP channel Capacity TODO: めちゃ適当
pub const UDP_CHANNEL_CAPACITY: usize = 1024;

/// Max TCP concurrent connections in total of all spawned TCP proxies
pub const MAX_TCP_CONCURRENT_CONNECTIONS: usize = 1024;

/// Max UDP concurrent connections in total of all spawned UDP proxies
/// For UDP, the connection remains until the lifetime expires.
/// This means that even a short communication, e.g., DNS, does not immediately release the connection.
pub const MAX_UDP_CONCURRENT_CONNECTIONS: usize = 2048;

/// Default UDP connection lifetime in seconds, can be configured for each protocol
/// UDP connection is managed by the source address + port.
/// If the connection is not used for this duration, it is pruned.
pub const UDP_CONNECTION_IDLE_LIFETIME: u32 = 30;

/// Periodic interval to prune inactive UDP connections
pub const UDP_CONNECTION_PRUNE_INTERVAL: u64 = 10;

/// UDP initial buffer packet lifetime in seconds
pub const UDP_INITIAL_BUFFER_LIFETIME: u64 = 1;

/// Maximum number of datagrams waiting for UDP protocol probing per listener.
pub const UDP_PROBE_CHANNEL_CAPACITY: usize = 1024;
/// Maximum number of active UDP flows waiting for additional probe datagrams per listener.
pub const UDP_PROBE_MAX_ENTRIES: usize = 2048;
/// Maximum payload bytes held by UDP probing per listener, including queued and in-handoff payloads.
pub const UDP_PROBE_MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of datagrams held for one UDP probing flow.
pub const UDP_PROBE_MAX_DATAGRAMS_PER_FLOW: usize = 8;
/// Maximum payload bytes held for one UDP probing flow.
pub const UDP_PROBE_MAX_BYTES_PER_FLOW: usize = 64 * 1024;
/// Maximum in-flight probing datagrams for one canonical source IP.
pub const UDP_PROBE_MAX_DATAGRAMS_PER_IP: usize = 64;
/// Maximum probing payload bytes for one canonical source IP.
pub const UDP_PROBE_MAX_BYTES_PER_IP: usize = 512 * 1024;
/// Maximum active probing entries for one canonical source IP.
pub const UDP_PROBE_MAX_ENTRIES_PER_IP: usize = 32;
/// Maximum in-flight probing datagrams for one native IPv6 /64 prefix.
pub const UDP_PROBE_MAX_DATAGRAMS_PER_IPV6_PREFIX: usize = 256;
/// Maximum probing payload bytes for one native IPv6 /64 prefix.
pub const UDP_PROBE_MAX_BYTES_PER_IPV6_PREFIX: usize = 2 * 1024 * 1024;
/// Maximum active probing entries for one native IPv6 /64 prefix.
pub const UDP_PROBE_MAX_ENTRIES_PER_IPV6_PREFIX: usize = 128;
/// Interval for checking expired UDP probing entries.
pub const UDP_PROBE_EXPIRY_INTERVAL_MILLIS: u64 = 100;
/// Minimum interval between aggregate UDP probing overload warnings.
pub const UDP_PROBE_OVERLOAD_WARNING_INTERVAL: u64 = 10;

/// Logging event name TODO: Other separated logs?
pub mod log_event_names {
  /// access log
  pub const ACCESS_LOG_START: &str = "rpxy-l4::conn::start";
  pub const ACCESS_LOG_FINISH: &str = "rpxy-l4::conn::finish";
}

/// DNS cache minimum TTL
/// Default: 30 seconds
pub const DNS_CACHE_MIN_TTL: Duration = Duration::from_secs(30);
/// DNS cache maximum TTL
/// Default: 1 hour
pub const DNS_CACHE_MAX_TTL: Duration = Duration::from_secs(3600);
