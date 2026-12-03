// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! Apply an access scope to a PromQL query: every selector must name a metric the user may
//! read, and gets a service matcher when the user may only read some services.

use promql_parser::{
    label::{MatchOp, Matcher},
    parser::{self, Expr, VectorSelector, token::T_EQL_REGEX},
};

use super::{Scope, StreamAccess};

const METRIC_NAME: &str = "__name__";

/// Check `query` against `scope` and return the query to run: the same text when nothing had
/// to be added, otherwise the query with the service matchers added.
pub fn authorize_promql(query: &str, scope: &Scope, service_field: &str) -> Result<String, String> {
    let mut expr =
        parser::parse(query).map_err(|e| format!("the query could not be read: {e}"))?;
    let mut changed = false;
    walk(&mut expr, &mut |selector| {
        changed |= restrict(selector, scope, service_field)?;
        Ok(())
    })?;
    Ok(if changed {
        expr.to_string()
    } else {
        query.to_string()
    })
}

/// The metric a selector reads, when it names exactly one.
fn metric_name(selector: &VectorSelector) -> Option<String> {
    if let Some(name) = &selector.name {
        return Some(name.clone());
    }
    selector
        .matchers
        .matchers
        .iter()
        .find(|m| m.name == METRIC_NAME && m.op == MatchOp::Equal)
        .map(|m| m.value.clone())
}

fn service_matcher(service_field: &str, services: &[String]) -> Result<Matcher, String> {
    if let [only] = services {
        return Ok(Matcher::new(MatchOp::Equal, service_field, only));
    }
    let pattern = services
        .iter()
        .map(|s| regex::escape(s))
        .collect::<Vec<_>>()
        .join("|");
    Matcher::new_matcher(T_EQL_REGEX, service_field.to_string(), pattern)
}

/// Returns whether the selector was changed.
fn restrict(
    selector: &mut VectorSelector,
    scope: &Scope,
    service_field: &str,
) -> Result<bool, String> {
    let access = match metric_name(selector) {
        Some(name) => match scope.stream("metrics", &name) {
            StreamAccess::Denied => {
                return Err(format!("you do not have access to the metric '{name}'"));
            }
            access => access,
        },
        // No single metric named (`{job="x"}`, `{__name__=~"http_.*"}`): only for users who
        // may read every metric.
        None => match scope.whole_type("metrics") {
            StreamAccess::Denied => {
                return Err(
                    "name the metric in every selector; you do not have access to all metrics"
                        .to_string(),
                );
            }
            access => access,
        },
    };
    let StreamAccess::Services(services) = access else {
        return Ok(false);
    };
    let matcher = service_matcher(service_field, &services)?;
    if selector.matchers.or_matchers.is_empty() {
        selector.matchers.matchers.push(matcher);
    } else {
        // `{a="1" or b="2"}`: each alternative is its own list of matchers.
        for group in selector.matchers.or_matchers.iter_mut() {
            group.push(matcher.clone());
        }
    }
    Ok(true)
}

fn walk(
    expr: &mut Expr,
    visit: &mut dyn FnMut(&mut VectorSelector) -> Result<(), String>,
) -> Result<(), String> {
    match expr {
        Expr::Aggregate(e) => {
            walk(&mut e.expr, visit)?;
            match e.param.as_mut() {
                Some(param) => walk(param, visit),
                None => Ok(()),
            }
        }
        Expr::Unary(e) => walk(&mut e.expr, visit),
        Expr::Binary(e) => {
            walk(&mut e.lhs, visit)?;
            walk(&mut e.rhs, visit)
        }
        Expr::Paren(e) => walk(&mut e.expr, visit),
        Expr::Subquery(e) => walk(&mut e.expr, visit),
        Expr::NumberLiteral(_) | Expr::StringLiteral(_) => Ok(()),
        Expr::VectorSelector(selector) => visit(selector),
        Expr::MatrixSelector(e) => visit(&mut e.vs),
        Expr::Call(e) => {
            for arg in e.args.args.iter_mut() {
                walk(arg, visit)?;
            }
            Ok(())
        }
        Expr::Extension(_) => Err("this query form is not available with restricted access".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::{super::StreamRule, *};

    fn scope(rules: &[(&str, &[&str])]) -> Scope {
        Scope {
            streams: rules
                .iter()
                .map(|(name, services)| StreamRule {
                    stream_type: "metrics".to_string(),
                    name: name.to_string(),
                    services: services.iter().map(|s| s.to_string()).collect(),
                })
                .collect(),
            folders: vec![],
        }
    }

    fn run(query: &str, scope: &Scope) -> Result<String, String> {
        authorize_promql(query, scope, "service_name")
    }

    #[test]
    fn an_unfiltered_metric_is_left_exactly_as_written() {
        let s = scope(&[("hikaricp_*", &[])]);
        let q = "sum by (pool) (rate(hikaricp_connections_acquire_count[5m]))";
        assert_eq!(run(q, &s).unwrap(), q);
    }

    #[test]
    fn a_metric_outside_the_scope_is_refused() {
        let s = scope(&[("hikaricp_*", &["jarvis-el"])]);
        assert!(run("up", &s).is_err());
        assert!(run("hikaricp_connections / on(pod) up", &s).is_err());
        assert!(run("sum(rate(up[5m]))", &s).is_err());
        assert!(run("{__name__=\"up\"}", &s).is_err());
        assert!(run("hikaricp_connections and on() (up > 0)", &s).is_err());
        assert!(run("max_over_time(up[1h:5m])", &s).is_err());
        assert!(run("topk(scalar(up), hikaricp_connections)", &s).is_err());
        assert!(run("label_replace(up, \"a\", \"$1\", \"b\", \"(.*)\")", &s).is_err());
    }

    #[test]
    fn a_selector_without_a_metric_needs_access_to_all_metrics() {
        let some = scope(&[("hikaricp_*", &[])]);
        assert!(run("{job=\"x\"}", &some).is_err());
        assert!(run("{__name__=~\"hikaricp_.*\"}", &some).is_err());

        let all = scope(&[("*", &["jarvis-el"])]);
        let out = run("{__name__=~\"hikaricp_.*\"}", &all).unwrap();
        assert!(out.contains("service_name=\"jarvis-el\""), "{out}");
    }

    #[test]
    fn a_service_matcher_is_added_to_every_selector() {
        let s = scope(&[("*", &["jarvis-el"])]);
        let out = run(
            "sum(rate(http_requests_total{status=\"500\"}[5m])) / sum(rate(http_requests_total[5m]))",
            &s,
        )
        .unwrap();
        assert_eq!(out.matches("service_name=\"jarvis-el\"").count(), 2, "{out}");
        // and the result is still valid PromQL with the matcher on each selector
        let reparsed = parser::parse(&out).unwrap();
        assert_eq!(reparsed.to_string(), out);
    }

    #[test]
    fn a_matcher_the_user_wrote_cannot_widen_the_filter() {
        let s = scope(&[("*", &["jarvis-el"])]);
        let out = run("up{service_name=~\".*\"}", &s).unwrap();
        // both matchers must hold, so only the allowed service is left
        assert!(out.contains("service_name=~\".*\""), "{out}");
        assert!(out.contains("service_name=\"jarvis-el\""), "{out}");
    }

    #[test]
    fn several_services_become_one_regex_matcher() {
        let s = scope(&[("*", &["jarvis-el", "ttl.pdd"])]);
        let out = run("up", &s).unwrap();
        assert!(out.contains("service_name=~\"jarvis\\\\-el|ttl\\\\.pdd\""), "{out}");
        assert!(parser::parse(&out).is_ok());
    }

    #[test]
    fn every_or_group_gets_the_matcher() {
        let s = scope(&[("*", &["jarvis-el"])]);
        let out = run("up{job=\"a\" or job=\"b\"}", &s).unwrap();
        assert_eq!(out.matches("service_name=\"jarvis-el\"").count(), 2, "{out}");
    }
}
