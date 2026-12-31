//! `override` of a proxy provider: what to change in each of its proxies.

use super::expression::Expression;
use super::fields::Pattern;
use super::{Map, Value};
use crate::rules::pattern::Replacer;
use crate::rules::text::quote;

fields! {
    /// What to change. A field that is not there is left as it is.
    Overrides as "provider.overrideSchema" {
        tfo: Option<bool> = "tfo",
        mptcp: Option<bool> = "mptcp",
        udp: Option<bool> = "udp",
        udp_over_tcp: Option<bool> = "udp-over-tcp",
        up: Option<String> = "up",
        down: Option<String> = "down",
        dialer_proxy: Option<String> = "dialer-proxy",
        skip_cert_verify: Option<bool> = "skip-cert-verify",
        name_cert_verify: Option<String> = "name-cert-verify",
        interface_name: Option<String> = "interface-name",
        routing_mark: Option<isize> = "routing-mark",
        ip_version: Option<String> = "ip-version",
        additional_prefix: Option<String> = "additional-prefix",
        additional_suffix: Option<String> = "additional-suffix",
        proxy_name: Vec<Rename> = "proxy-name",
        expressions: Vec<Expression> = "override-expr",
    }

    /// How to change a name.
    Rename as "provider.overrideProxyNameSchema" {
        /// What to replace.
        pattern: Option<Pattern> = must "pattern",
        /// What to put there. `$1` and the like stand for groups of the pattern.
        target: String = must "target",
    }
}

impl Overrides {
    /// Makes the names ready to be changed.
    pub(super) fn renames(&self) -> Result<Vec<Replacer>, String> {
        let ready = |rename: &Rename| {
            let pattern = rename
                .pattern
                .as_ref()
                .ok_or("a pattern of proxy-name is empty")?;
            Replacer::new(&pattern.0, &rename.target)
        };
        self.proxy_name.iter().map(ready).collect()
    }

    /// Changes the fields of a proxy.
    pub(super) fn apply(
        &self,
        renames: &[Replacer],
        fields: &mut Map<Value>,
    ) -> Result<(), String> {
        for (name, value) in [
            ("tfo", self.tfo),
            ("mptcp", self.mptcp),
            ("udp", self.udp),
            ("udp-over-tcp", self.udp_over_tcp),
            ("skip-cert-verify", self.skip_cert_verify),
        ] {
            if let Some(value) = value {
                fields.set(name, value);
            }
        }
        for (name, value) in [
            ("up", &self.up),
            ("down", &self.down),
            ("dialer-proxy", &self.dialer_proxy),
            ("name-cert-verify", &self.name_cert_verify),
            ("interface-name", &self.interface_name),
            ("ip-version", &self.ip_version),
        ] {
            if let Some(value) = value {
                fields.set(name, value.as_str());
            }
        }
        if let Some(mark) = self.routing_mark {
            fields.set("routing-mark", mark as i64);
        }

        if let Some(Value::Text(name)) = fields.get("name") {
            let mut name = name.to_string();
            for rename in renames {
                name = rename.replace(&name);
            }
            let around = |text: &Option<String>| text.clone().unwrap_or_default();
            let (before, behind) = (
                around(&self.additional_prefix),
                around(&self.additional_suffix),
            );
            fields.set("name", format!("{before}{name}{behind}").as_str());
        }
        for (at, expression) in self.expressions.iter().enumerate() {
            expression.apply(fields).map_err(|why| {
                let source = quote(&expression.source);
                format!("override-expr[{at}] {source}: {why}")
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::decode::read_into;
    use super::super::fields::{self, Names};
    use super::{Map, Overrides, Value};

    /// What the reference makes of most of these cannot be seen from outside.
    #[test]
    fn every_field_ends_up_where_it_belongs() {
        let text = "{tfo: true, mptcp: false, udp: true, udp-over-tcp: false, up: 1, down: 2, dialer-proxy: d,
            skip-cert-verify: true, name-cert-verify: n, interface-name: i, routing-mark: 3, ip-version: ipv4}";
        let read = |text: &str| {
            let mut map = Map::<Value>::default();
            read_into(text.as_bytes(), &mut map).expect("a map");
            map
        };
        let want = read(text);
        let mut overrides = Overrides::default();
        fields::read(&want, Names::AnyCase, &mut overrides).expect("overrides");
        let mut proxy = read("{down: old, other: kept, name: a}");
        overrides.apply(&[], &mut proxy).expect("a proxy");
        assert_eq!(proxy.len(), want.len() + 2);
        let show = |value: Option<&Value>| value.map(|value| value.show('v'));
        for (name, value) in want.iter() {
            assert_eq!(show(proxy.get(name)), show(Some(value)), "{name}");
        }
    }
}
