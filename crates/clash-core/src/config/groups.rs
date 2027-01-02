//! `proxy-groups`: outbounds that pick one of several others.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use fancy_regex::Regex;

use super::fields::{self, Names};
use super::outbounds::{Outbound, Outbounds};
use super::proxy_providers::{filters, matches, types};
use super::{Map, Value};
use crate::Error;
use crate::error::error;
use crate::rules::{Ranges, ranges, text};

const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

/// How a group picks one of its members.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GroupKind {
    /// The user does.
    #[default]
    Select,
    /// The fastest one.
    UrlTest,
    /// The first that works.
    Fallback,
    /// All of them in turn, or by what a connection is about.
    LoadBalance,
}

impl GroupKind {
    /// Its name, as the API shows it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Select => "Selector",
            Self::UrlTest => "URLTest",
            Self::Fallback => "Fallback",
            Self::LoadBalance => "LoadBalance",
        }
    }
}

/// How a `load-balance` group spreads connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Strategy {
    /// The same site always gets the same member.
    #[default]
    ConsistentHashing,
    /// One after the other.
    RoundRobin,
    /// The same source and site get the same member for a while.
    StickySessions,
}

fields! {
    GroupFields as "outboundgroup.GroupCommonOption" {
        name: String = must "name",
        kind: String = must "type",
        proxies: Vec<String> = "proxies",
        providers: Vec<String> = "use",
        url: String = "url",
        interval: isize = "interval",
        timeout: isize = "timeout",
        max_failed_times: isize = "max-failed-times",
        empty_fallback: String = "empty-fallback",
        lazy: bool = "lazy" or true,
        disable_udp: bool = "disable-udp",
        filter: String = "filter",
        exclude_filter: String = "exclude-filter",
        exclude_type: String = "exclude-type",
        expected_status: String = "expected-status",
        include_all: bool = "include-all",
        include_all_proxies: bool = "include-all-proxies",
        include_all_providers: bool = "include-all-providers",
        hidden: bool = "hidden",
        icon: String = "icon",
    }

    UrlTestFields as "outboundgroup.URLTestOption" {
        tolerance: u16 = "tolerance",
    }

    SelectFields as "outboundgroup.SelectorOption" {
        default_selected: String = "default-selected",
    }

    LoadBalanceFields as "outboundgroup.LoadBalanceOption" {
        strategy: String = "strategy",
        hash_key: String = "hash-key",
    }
}

/// One of `proxy-groups`.
#[derive(Debug, Default)]
pub struct Group {
    /// Its name.
    pub name: String,
    /// How it picks a member.
    pub kind: GroupKind,
    /// The names of its members, in order.
    pub proxies: Vec<String>,
    /// The names of the providers whose proxies are members too.
    pub providers: Vec<String>,
    /// The proxy that stands in when it has no member.
    pub empty_fallback: String,
    /// The page that tells whether a member works.
    pub url: String,
    /// How often members are tested, in seconds. 0 for not at all.
    pub interval: isize,
    /// How long a test may take, in milliseconds.
    pub timeout: isize,
    /// After how many failed connections the members are tested at once.
    pub max_failed_times: isize,
    /// Whether tests stop while nobody uses the group.
    pub lazy: bool,
    /// Whether it takes no UDP.
    pub disable_udp: bool,
    /// The answers that count as working.
    pub expected_status: Ranges<u16>,
    /// The same as the profile has it, or `*`.
    pub expected_status_text: String,
    /// Whether apps should not show it.
    pub hidden: bool,
    /// The picture that apps show.
    pub icon: String,
    /// For `url-test`: by how many milliseconds another member has to be faster.
    pub tolerance: u16,
    /// For `select`: the member that is picked at first.
    pub default_selected: String,
    /// For `load-balance`: how connections are spread.
    pub strategy: Strategy,
    /// For `load-balance`: whether the user a connection comes from decides, and not where it goes.
    pub by_user: bool,
    filters: Vec<Regex>,
    exclude_filters: Vec<Regex>,
    exclude_types: Vec<String>,
}

impl Group {
    /// The group `GLOBAL`, which is there without a word in the profile.
    pub(super) fn of_all(proxies: Vec<String>) -> Self {
        Self {
            name: "GLOBAL".to_owned(),
            proxies,
            empty_fallback: "COMPATIBLE".to_owned(),
            timeout: 5000,
            max_failed_times: 5,
            lazy: true,
            ..Self::default()
        }
    }
}

/// Something that stands for an outbound.
pub trait Member: Clone {
    /// The outbound.
    fn outbound(&self) -> &Outbound;
}

impl Member for Arc<Outbound> {
    fn outbound(&self) -> &Outbound {
        self
    }
}

/// Puts what matches the first filter first, and so on. Each name comes once.
fn in_order_of_filters<T: Member>(all: &[T], filters: &[Regex]) -> Vec<T> {
    let mut seen = HashSet::new();
    let mut sorted = Vec::new();
    for filter in filters {
        for one in all {
            let name = one.outbound().name();
            if matches(filter, name) && seen.insert(name) {
                sorted.push(one.clone());
            }
        }
    }
    sorted
}

impl Group {
    /// Picks the members from the proxies that the group names, and from what each of its providers has. There may be
    /// none, and then `empty_fallback` stands in.
    pub(crate) fn pick<T: Member>(
        &self,
        named: Vec<T>,
        provided: impl IntoIterator<Item = Vec<T>>,
    ) -> Vec<T> {
        let mut members = named;
        for own in provided {
            members.extend(if self.filters.is_empty() {
                own
            } else {
                in_order_of_filters(&own, &self.filters)
            });
        }
        if self.sorts_all() {
            let mut sorted = in_order_of_filters(&members, &self.filters);
            let mut seen: HashSet<_> = sorted
                .iter()
                .map(|one| one.outbound().name().to_owned())
                .collect();
            sorted.extend(
                members
                    .into_iter()
                    .filter(|one| seen.insert(one.outbound().name().to_owned())),
            );
            members = sorted;
        }
        members.retain(|one| {
            let one = one.outbound();
            let is_type = |name: &String| text::equal_fold(name, one.type_name());
            let excluded = |filter: &Regex| matches(filter, one.name());
            !self.exclude_filters.iter().any(excluded) && !self.exclude_types.iter().any(is_type)
        });
        members
    }

    /// Whether members are sorted by the filters, and not only those of each provider.
    fn sorts_all(&self) -> bool {
        // The members it names count as those of one more provider.
        let sources = self.providers.len() + usize::from(!self.proxies.is_empty());
        sources > 1 && self.filters.len() > 1
    }

    /// How many members stay the first ones whatever a provider has, if these are picked from what comes before it.
    pub(crate) fn sure<T: Member>(&self, before: &[T]) -> usize {
        match &*self.filters {
            [first, ..] if self.sorts_all() => {
                let is_first = |one: &&T| matches(first, one.outbound().name());
                before.iter().take_while(is_first).count()
            }
            _ => before.len(),
        }
    }
}

impl Outbounds {
    /// The members of a group, with those of its providers as the profile has them.
    #[must_use]
    pub fn members(&self, group: &Group) -> Vec<Arc<Outbound>> {
        let named = (group.proxies.iter()).filter_map(|name| self.by_name.get(name).cloned());
        let providers = group
            .providers
            .iter()
            .filter_map(|name| self.providers.get(name));
        let mut members = group.pick(named.collect(), providers.map(|one| one.proxies.clone()));
        if members.is_empty() {
            members.extend(self.by_name.get(&group.empty_fallback).cloned());
        }
        members
    }

    /// Reads one of `proxy-groups`. All that it names has to be there already.
    pub(super) fn read_group(
        &mut self,
        map: &Map<Value>,
        proxies: &[String],
    ) -> Result<Group, Error> {
        let mut fields = GroupFields::default();
        if fields::read(map, Names::AnyCase, &mut fields).is_err()
            || fields.kind.is_empty()
            || fields.name.is_empty()
        {
            return error("format error");
        }
        let name = fields.name;
        let wrong = |why: String| Error(format!("{name}: {why}"));
        if fields.empty_fallback.is_empty() {
            "COMPATIBLE".clone_into(&mut fields.empty_fallback);
        }
        let fallback = &fields.empty_fallback;
        if !matches!(
            self.by_name.get(fallback).map(|one| &**one),
            Some(Outbound::Proxy(_))
        ) {
            return Err(wrong(format!(
                "empty fallback proxy '{fallback}' not found"
            )));
        }
        if fields.include_all || fields.include_all_providers {
            fields.providers = self.providers.keys().cloned().collect();
        }
        if fields.include_all || fields.include_all_proxies {
            let filters = filters(&fields.filter, "filter").map_err(|why| wrong(why.0))?;
            for proxy in proxies {
                let times = match filters.as_slice() {
                    [] => 1,
                    // One that two filters match is there twice.
                    all => all.iter().filter(|filter| matches(filter, proxy)).count(),
                };
                fields
                    .proxies
                    .extend(std::iter::repeat_n(proxy.clone(), times));
            }
            if fields.proxies.is_empty() && fields.providers.is_empty() {
                fields.proxies.push(fields.empty_fallback.clone());
            }
        }
        if fields.proxies.is_empty() && fields.providers.is_empty() {
            return Err(wrong("`use` or `proxies` missing".to_owned()));
        }
        let expected_status = ranges(&fields.expected_status).map_err(|why| wrong(why.0))?;

        // Members of a provider are tested with the page that the profile has for the group, and not with the usual one.
        let own_page = (fields.url.clone(), fields.interval);
        let mut test_url = "";
        for name in &fields.providers {
            match self.providers.get(name) {
                Some(provider) if test_url.is_empty() => test_url = &provider.health_check.url,
                Some(_) => {}
                None if self.has_group_of_proxies(name) => {
                    let why = format!("proxy group {name} can't contains in `use`");
                    return Err(wrong(why));
                }
                None => return Err(wrong(format!("'{name}' not found"))),
            }
        }
        if fields.url.is_empty() {
            let url = if test_url.is_empty() {
                DEFAULT_TEST_URL
            } else {
                test_url
            };
            url.clone_into(&mut fields.url);
        }
        let is_unknown = |name: &&String| !self.by_name.contains_key(*name);
        if let Some(name) = fields.proxies.iter().find(is_unknown) {
            return Err(wrong(format!("'{name}' not found")));
        }
        if !fields.proxies.is_empty() {
            if self.providers.contains_key(&name) {
                return Err(wrong("duplicate provider name".to_owned()));
            }
            if fields.interval == 0 && fields.kind != "select" && fields.kind != "relay" {
                fields.interval = 300;
            }
        }

        let (mut tolerance, mut default_selected) = (0, String::new());
        let (mut strategy, mut by_user) = (Strategy::default(), false);
        let kind = match fields.kind.as_str() {
            "url-test" => {
                let mut own = UrlTestFields::default();
                fields::read(map, Names::AnyCase, &mut own).map_err(Error)?;
                tolerance = own.tolerance;
                GroupKind::UrlTest
            }
            "select" => {
                let mut own = SelectFields::default();
                fields::read(map, Names::AnyCase, &mut own).map_err(Error)?;
                default_selected = own.default_selected;
                GroupKind::Select
            }
            "fallback" => GroupKind::Fallback,
            "load-balance" => {
                let mut own = LoadBalanceFields::default();
                fields::read(map, Names::AnyCase, &mut own).map_err(Error)?;
                (strategy, by_user) = spread(&own.strategy, &own.hash_key)?;
                GroupKind::LoadBalance
            }
            "relay" => {
                return error(format!(
                    "unsupported type: The group [{name}] with relay type was removed, please using dialer-proxy instead"
                ));
            }
            other => return error(format!("unsupported type: {other}")),
        };
        let own_filters = filters(&fields.filter, "filter").map_err(|why| wrong(why.0))?;
        let exclude_filters =
            filters(&fields.exclude_filter, "excludeFilter").map_err(|why| wrong(why.0))?;
        let or_usual = |number: isize, usual| if number == 0 { usual } else { number };
        let (url, interval) = own_page;
        for name in &fields.providers {
            if let Some(provider) = self.providers.get_mut(name) {
                provider.add_page(&url, &expected_status, &fields.filter, interval);
            }
        }
        Ok(Group {
            kind,
            proxies: fields.proxies,
            providers: fields.providers,
            empty_fallback: fields.empty_fallback,
            url: fields.url,
            interval: fields.interval,
            timeout: or_usual(fields.timeout, 5000),
            max_failed_times: or_usual(fields.max_failed_times, 5),
            lazy: fields.lazy,
            disable_udp: fields.disable_udp,
            expected_status,
            expected_status_text: match fields.expected_status.trim() {
                "" => "*".to_owned(),
                status => status.to_owned(),
            },
            hidden: fields.hidden,
            icon: fields.icon,
            tolerance,
            default_selected,
            strategy,
            by_user,
            filters: own_filters,
            exclude_filters,
            exclude_types: types(&fields.exclude_type),
            name,
        })
    }

    fn has_group_of_proxies(&self, name: &str) -> bool {
        matches!(self.by_name.get(name).map(|one| &**one),
            Some(Outbound::Group(group)) if !group.proxies.is_empty())
    }
}

/// How a `load-balance` group spreads connections, and whether by user.
fn spread(strategy: &str, hash_key: &str) -> Result<(Strategy, bool), Error> {
    let by_user = match hash_key {
        "" => false,
        "in-user" => true,
        other => return error(format!("unsupported hash-key: {other}")),
    };
    let strategy = match strategy {
        "" | "consistent-hashing" => Strategy::ConsistentHashing,
        "round-robin" if by_user => {
            return error("unsupported hash-key: round-robin does not hash");
        }
        "round-robin" => Strategy::RoundRobin,
        "sticky-sessions" => Strategy::StickySessions,
        other => return error(format!("unsupported strategy: {other}")),
    };
    Ok((strategy, by_user))
}

/// Sorts groups so that each comes behind those it names, or says which go round in a circle.
pub fn members_first(groups: &[Map<Value>]) -> Result<Vec<&Map<Value>>, Error> {
    struct Node<'a> {
        name: String,
        /// Empty for a name that is no group.
        map: Option<&'a Map<Value>>,
        members: Vec<usize>,
        /// How many groups name it that are not sorted yet.
        named_by: usize,
    }
    let mut nodes: Vec<Node<'_>> = Vec::new();
    let mut known: HashMap<String, usize> = HashMap::new();
    let mut find = |name: &str, nodes: &mut Vec<Node<'_>>| {
        *known.entry(name.to_owned()).or_insert_with(|| {
            nodes.push(Node {
                name: name.to_owned(),
                map: None,
                members: Vec::new(),
                named_by: 0,
            });
            nodes.len() - 1
        })
    };
    for map in groups {
        let mut fields = GroupFields::default();
        fields::read(map, Names::AnyCase, &mut fields)
            .map_err(|why| Error(format!("ProxyGroup {}: {why}", fields_name(map))))?;
        let at = find(&fields.name, &mut nodes);
        if nodes[at].map.replace(map).is_some() {
            let name = fields.name;
            return error(format!("ProxyGroup {name}: duplicate group name"));
        }
        for member in &fields.proxies {
            let member = find(member, &mut nodes);
            nodes[at].members.push(member);
            nodes[member].named_by += 1;
        }
    }

    let mut sorted = Vec::with_capacity(groups.len());
    let mut left: Vec<bool> = nodes.iter().map(|_| true).collect();
    // The last of the profile first, as the list is turned round in the end.
    let mut queue: VecDeque<_> = (0..nodes.len())
        .rev()
        .filter(|&at| nodes[at].named_by == 0)
        .collect();
    while let Some(at) = queue.pop_front() {
        left[at] = false;
        sorted.extend(nodes[at].map);
        for member in nodes[at].members.clone() {
            nodes[member].named_by -= 1;
            if nodes[member].named_by == 0 {
                queue.push_back(member);
            }
        }
    }
    if !left.contains(&true) {
        sorted.reverse();
        return Ok(sorted);
    }
    // What only leads out of a circle is no part of it.
    let mut open: Vec<_> = nodes.iter().map(|node| node.members.len()).collect();
    let mut named_by = vec![Vec::new(); nodes.len()];
    for (at, node) in nodes.iter().enumerate().filter(|(at, _)| left[*at]) {
        for &member in &node.members {
            named_by[member].push(at);
        }
    }
    let mut ends: Vec<_> = (0..nodes.len()).filter(|&at| open[at] == 0).collect();
    while let Some(at) = ends.pop() {
        left[at] = false;
        for &by in &named_by[at] {
            open[by] -= 1;
            if open[by] == 0 {
                ends.push(by);
            }
        }
    }
    let circle = nodes.iter().zip(left).filter(|(_, left)| *left);
    let circle: Vec<_> = circle.map(|(node, _)| node.name.as_str()).collect();
    error(format!(
        "loop is detected in ProxyGroup, please check following ProxyGroups: [{}]",
        circle.join(" ")
    ))
}

fn fields_name(map: &Map<Value>) -> &str {
    match map.get("name") {
        Some(Value::Text(name)) => name,
        _ => "",
    }
}
