//! Proxies of SOCKS5. Not spoken yet.

use crate::config::proxy_options::Socks5;
use crate::proxies::Protocol;

impl Protocol for Socks5 {}
