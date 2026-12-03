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

//! Apply an access scope to a SQL query: refuse it when it reads a stream the user may not
//! read, and add `service IN (...)` to every SELECT that reads a stream the user may only read
//! for some services.

use std::{collections::HashMap, ops::ControlFlow};

use sqlparser::{
    ast::{
        BinaryOperator, Expr, Ident, Query, Select, SetExpr, Statement, TableFactor, Value,
        ValueWithSpan, Visit, VisitMut, Visitor, VisitorMut,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
    tokenizer::{Span, Token},
};

use super::{Scope, StreamAccess};

/// SQL prefixes that name a stream type, as in `SELECT * FROM "metrics"."up"`.
fn stream_type_of(prefix: &str) -> Option<&'static str> {
    match prefix.to_ascii_lowercase().as_str() {
        "logs" => Some("logs"),
        "metrics" => Some("metrics"),
        "traces" => Some("traces"),
        "enrich" | "enrichment_tables" => Some("enrichment_tables"),
        "metadata" => Some("metadata"),
        "index" => Some("index"),
        _ => None,
    }
}

/// Check `sql` against `scope` and return the query to run: the same text when nothing had to
/// be added, otherwise the query with the service filters added.
pub fn authorize_sql(
    sql: &str,
    default_type: &str,
    scope: &Scope,
    service_field: &str,
) -> Result<String, String> {
    let prepared = config::utils::query_select_utils::replace_o2_custom_patterns(sql)
        .unwrap_or_else(|_| sql.to_string());
    let mut statements = Parser::parse_sql(&PostgreSqlDialect {}, &prepared)
        .map_err(|e| format!("the query could not be read: {e}"))?;
    if statements.len() != 1 {
        return Err("exactly one SQL statement is allowed".to_string());
    }
    let mut statement = statements.pop().unwrap();
    if !matches!(statement, Statement::Query(_)) {
        return Err("only SELECT queries are allowed".to_string());
    }

    let mut visitor = ScopeVisitor {
        scope,
        default_type,
        service_field,
        cte_frames: Vec::new(),
        cte_bodies: HashMap::new(),
        tables_seen: 0,
        tables_handled: 0,
        changed: false,
        denied: None,
    };
    let _ = VisitMut::visit(&mut statement, &mut visitor);
    if let Some(reason) = visitor.denied {
        return Err(reason);
    }
    // Every table the parser found must have been checked by `select`. A table somewhere this
    // code does not look at is refused rather than let through.
    if visitor.tables_seen != visitor.tables_handled {
        return Err("this query form is not available with restricted access".to_string());
    }
    Ok(if visitor.changed {
        statement.to_string()
    } else {
        sql.to_string()
    })
}

/// `column IN ('a', 'b')`.
fn service_in(column: Expr, services: &[String]) -> Expr {
    Expr::InList {
        expr: Box::new(column),
        list: services
            .iter()
            .map(|s| {
                Expr::Value(ValueWithSpan {
                    value: Value::SingleQuotedString(s.clone()),
                    span: Span::empty(),
                })
            })
            .collect(),
        negated: false,
    }
}

/// Apply a scope to a WHERE fragment such as the `filter` of a trace list. The fragment must
/// be a single condition without a subquery, so it can neither close a parenthesis early nor
/// read another stream. With `services`, the service filter is added to it.
pub fn restrict_filter(
    filter: &str,
    services: &[String],
    service_field: &str,
) -> Result<String, String> {
    let filter = filter.trim();
    let condition = if filter.is_empty() {
        None
    } else {
        let dialect = PostgreSqlDialect {};
        let mut parser = Parser::new(&dialect)
            .try_with_sql(filter)
            .map_err(|e| format!("the filter could not be read: {e}"))?;
        let condition = parser
            .parse_expr()
            .map_err(|e| format!("the filter could not be read: {e}"))?;
        if parser.peek_token().token != Token::EOF {
            return Err("the filter must be a single condition".to_string());
        }
        struct FindQuery;
        impl Visitor for FindQuery {
            type Break = ();
            fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
                ControlFlow::Break(())
            }
        }
        if Visit::visit(&condition, &mut FindQuery).is_break() {
            return Err("subqueries in a filter are not available with restricted access".into());
        }
        Some(condition)
    };
    if services.is_empty() {
        return Ok(filter.to_string());
    }
    let service = service_in(Expr::Identifier(Ident::new(service_field)), services);
    Ok(match condition {
        None => service.to_string(),
        Some(condition) => Expr::BinaryOp {
            left: Box::new(Expr::Nested(Box::new(condition))),
            op: BinaryOperator::And,
            right: Box::new(service),
        }
        .to_string(),
    })
}

/// The CTE names one query adds to, and takes away from, what is visible inside it.
struct CteFrame {
    /// CTEs this query declares.
    names: Vec<String>,
    /// For the body of a CTE: the CTEs of the same WITH list that are declared after it and so
    /// are not visible in it. A name hidden here is never treated as a CTE, even when a query
    /// further out declares it too; the reference is then checked as a stream.
    hidden: Vec<String>,
}

struct ScopeVisitor<'a> {
    scope: &'a Scope,
    default_type: &'a str,
    service_field: &'a str,
    /// One frame per enclosing query, innermost last.
    cte_frames: Vec<CteFrame>,
    /// Address of each CTE body met so far, with the names hidden inside it.
    cte_bodies: HashMap<usize, Vec<String>>,
    tables_seen: usize,
    tables_handled: usize,
    changed: bool,
    denied: Option<String>,
}

impl ScopeVisitor<'_> {
    /// Whether `name` refers to a CTE at the point being visited.
    fn is_cte(&self, name: &str) -> bool {
        for frame in self.cte_frames.iter().rev() {
            if frame.hidden.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                return false;
            }
            if frame.names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                return true;
            }
        }
        false
    }

    fn set_expr(&mut self, body: &mut SetExpr) -> Result<(), String> {
        match body {
            SetExpr::Select(select) => self.select(select),
            SetExpr::SetOperation { left, right, .. } => {
                self.set_expr(left)?;
                self.set_expr(right)
            }
            // A parenthesized query is visited on its own by `pre_visit_query`.
            SetExpr::Query(_) => Ok(()),
            _ => Err("only SELECT queries are allowed".to_string()),
        }
    }

    fn select(&mut self, select: &mut Select) -> Result<(), String> {
        // With a single table the column needs no qualifier, which keeps the query as close
        // to what the user wrote as possible.
        let qualify = !(select.from.len() == 1
            && select.from[0].joins.is_empty()
            && matches!(select.from[0].relation, TableFactor::Table { .. }));
        let mut predicates = Vec::new();
        for table in &select.from {
            self.factor(&table.relation, qualify, &mut predicates)?;
            for join in &table.joins {
                self.factor(&join.relation, qualify, &mut predicates)?;
            }
        }
        for predicate in predicates {
            self.changed = true;
            select.selection = Some(match select.selection.take() {
                None => predicate,
                Some(existing) => Expr::BinaryOp {
                    left: Box::new(Expr::Nested(Box::new(existing))),
                    op: BinaryOperator::And,
                    right: Box::new(predicate),
                },
            });
        }
        Ok(())
    }

    fn factor(
        &mut self,
        factor: &TableFactor,
        qualify: bool,
        predicates: &mut Vec<Expr>,
    ) -> Result<(), String> {
        match factor {
            TableFactor::Table {
                name, alias, args, ..
            } => {
                if args.is_some() {
                    return Err("table functions are not available with restricted access".into());
                }
                let mut idents = Vec::with_capacity(name.0.len());
                for part in &name.0 {
                    match part.as_ident() {
                        Some(ident) => idents.push(ident),
                        None => return Err("unsupported table name".to_string()),
                    }
                }
                let (stream_type, stream) = match idents.as_slice() {
                    [stream] => (self.default_type, *stream),
                    [prefix, stream] => match stream_type_of(&prefix.value) {
                        Some(t) => (t, *stream),
                        None => return Err(format!("unknown stream type '{}'", prefix.value)),
                    },
                    _ => return Err(format!("unsupported table name '{name}'")),
                };
                self.tables_handled += 1;

                if idents.len() == 1 && self.is_cte(&stream.value) {
                    return Ok(());
                }

                match self.scope.stream(stream_type, &stream.value) {
                    StreamAccess::Denied => Err(format!(
                        "you do not have access to the {stream_type} stream '{}'",
                        stream.value
                    )),
                    StreamAccess::All => Ok(()),
                    StreamAccess::Services(services) => {
                        let column = Ident::new(self.service_field);
                        let column = if qualify {
                            let qualifier = alias
                                .as_ref()
                                .map(|a| a.name.clone())
                                .unwrap_or_else(|| stream.clone());
                            Expr::CompoundIdentifier(vec![qualifier, column])
                        } else {
                            Expr::Identifier(column)
                        };
                        predicates.push(service_in(column, &services));
                        Ok(())
                    }
                }
            }
            // Its query is visited on its own by `pre_visit_query`.
            TableFactor::Derived { .. } => Ok(()),
            TableFactor::NestedJoin {
                table_with_joins, ..
            } => {
                self.factor(&table_with_joins.relation, true, predicates)?;
                for join in &table_with_joins.joins {
                    self.factor(&join.relation, true, predicates)?;
                }
                Ok(())
            }
            _ => Err("this FROM clause is not available with restricted access".to_string()),
        }
    }
}

impl VisitorMut for ScopeVisitor<'_> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &mut Query) -> ControlFlow<Self::Break> {
        let mut names: Vec<String> = Vec::new();
        if let Some(with) = &query.with {
            names = with
                .cte_tables
                .iter()
                .map(|cte| cte.alias.name.value.clone())
                .collect();
            // A CTE sees the ones declared before it, and itself only in WITH RECURSIVE.
            for (i, cte) in with.cte_tables.iter().enumerate() {
                let first_hidden = if with.recursive { i + 1 } else { i };
                let body = cte.query.as_ref() as *const Query as usize;
                self.cte_bodies.insert(body, names[first_hidden..].to_vec());
            }
        }
        let hidden = self
            .cte_bodies
            .remove(&(query as *const Query as usize))
            .unwrap_or_default();
        self.cte_frames.push(CteFrame { names, hidden });
        if let Err(reason) = self.set_expr(&mut query.body) {
            self.denied = Some(reason);
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &mut Query) -> ControlFlow<Self::Break> {
        self.cte_frames.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &mut TableFactor) -> ControlFlow<Self::Break> {
        if matches!(factor, TableFactor::Table { .. }) {
            self.tables_seen += 1;
        }
        ControlFlow::Continue(())
    }
}

#[cfg(test)]
mod tests {
    use super::{super::StreamRule, *};

    fn scope() -> Scope {
        let rule = |t: &str, name: &str, services: &[&str]| StreamRule {
            stream_type: t.to_string(),
            name: name.to_string(),
            services: services.iter().map(|s| s.to_string()).collect(),
        };
        Scope {
            streams: vec![
                rule("logs", "jarvis_el", &[]),
                rule("logs", "shared", &["jarvis-el", "deviceiq"]),
                rule("traces", "default", &["jarvis-el"]),
                rule("metrics", "*", &["jarvis-el"]),
            ],
            folders: vec![],
        }
    }

    fn run(sql: &str) -> Result<String, String> {
        authorize_sql(sql, "logs", &scope(), "service_name")
    }

    fn run_as(sql: &str, default_type: &str) -> Result<String, String> {
        authorize_sql(sql, default_type, &scope(), "service_name")
    }

    #[test]
    fn an_unfiltered_stream_is_left_exactly_as_written() {
        let sql = "select  *  from \"jarvis_el\"  where level='error' order by _timestamp desc";
        assert_eq!(run(sql).unwrap(), sql);
    }

    #[test]
    fn a_stream_outside_the_scope_is_refused() {
        assert!(run("SELECT * FROM secret").is_err());
        assert!(run("SELECT * FROM \"secret\" WHERE a = 1").is_err());
        assert!(run("SELECT * FROM jarvis_el j JOIN secret s ON j.id = s.id").is_err());
        assert!(run("SELECT * FROM jarvis_el WHERE id IN (SELECT id FROM secret)").is_err());
        assert!(run("SELECT (SELECT max(a) FROM secret) FROM jarvis_el").is_err());
        assert!(run("SELECT * FROM jarvis_el UNION ALL SELECT * FROM secret").is_err());
        assert!(run("SELECT * FROM (SELECT * FROM secret) t").is_err());
        assert!(run("SELECT * FROM jarvis_el WHERE EXISTS (SELECT 1 FROM secret)").is_err());
        // the stream type in the query decides which rule applies
        assert!(run("SELECT * FROM \"traces\".\"jarvis_el\"").is_err());
        assert!(run_as("SELECT * FROM jarvis_el", "traces").is_err());
    }

    #[test]
    fn a_service_filter_is_added() {
        assert_eq!(
            run("SELECT * FROM shared").unwrap(),
            "SELECT * FROM shared WHERE service_name IN ('deviceiq', 'jarvis-el')"
        );
        assert_eq!(
            run_as("SELECT * FROM \"default\" WHERE duration > 5 OR status = 2", "traces")
                .unwrap(),
            "SELECT * FROM \"default\" WHERE (duration > 5 OR status = 2) AND service_name IN ('jarvis-el')"
        );
        assert_eq!(
            run_as(
                "SELECT histogram(_timestamp) AS t, count(*) FROM hikaricp_connections GROUP BY t",
                "metrics"
            )
            .unwrap(),
            "SELECT histogram(_timestamp) AS t, count(*) FROM hikaricp_connections WHERE service_name IN ('jarvis-el') GROUP BY t"
        );
    }

    #[test]
    fn the_filter_cannot_be_escaped_with_or() {
        let out = run("SELECT * FROM shared WHERE 1 = 1 OR service_name = 'other'").unwrap();
        assert_eq!(
            out,
            "SELECT * FROM shared WHERE (1 = 1 OR service_name = 'other') AND service_name IN ('deviceiq', 'jarvis-el')"
        );
    }

    #[test]
    fn every_select_that_reads_a_filtered_stream_gets_the_filter() {
        let out = run(
            "SELECT * FROM shared WHERE id IN (SELECT id FROM shared WHERE a = 1) \
             UNION ALL SELECT * FROM shared",
        )
        .unwrap();
        assert_eq!(out.matches("service_name IN ('deviceiq', 'jarvis-el')").count(), 3);

        let out = run("SELECT * FROM (SELECT * FROM shared) t WHERE t.a = 1").unwrap();
        assert_eq!(out.matches("service_name IN").count(), 1);

        let out =
            run("WITH x AS (SELECT * FROM shared) SELECT count(*) FROM x WHERE a = 1").unwrap();
        assert_eq!(
            out,
            "WITH x AS (SELECT * FROM shared WHERE service_name IN ('deviceiq', 'jarvis-el')) SELECT count(*) FROM x WHERE a = 1"
        );
    }

    #[test]
    fn joins_qualify_the_column() {
        let out = run("SELECT * FROM shared s JOIN jarvis_el j ON s.id = j.id").unwrap();
        assert_eq!(
            out,
            "SELECT * FROM shared s JOIN jarvis_el j ON s.id = j.id WHERE s.service_name IN ('deviceiq', 'jarvis-el')"
        );
        let out = run("SELECT * FROM jarvis_el, shared WHERE jarvis_el.id = shared.id").unwrap();
        assert!(out.ends_with("AND shared.service_name IN ('deviceiq', 'jarvis-el')"));
        let out = run("SELECT * FROM shared a JOIN shared b ON a.id = b.id").unwrap();
        assert!(out.contains("a.service_name IN"));
        assert!(out.contains("b.service_name IN"));
    }

    #[test]
    fn a_cte_cannot_hide_a_stream() {
        // `secret` is read inside `x` before the CTE called `secret` exists
        assert!(
            run("WITH x AS (SELECT * FROM secret), secret AS (SELECT 1) SELECT * FROM x").is_err()
        );
        // the outer `secret` is the stream; the CTE only exists inside the subquery
        assert!(
            run("SELECT * FROM secret WHERE a IN (WITH secret AS (SELECT 1 AS a) SELECT a FROM secret)")
                .is_err()
        );
        // a CTE does not see itself: the inner `secret` is the stream
        assert!(run("WITH secret AS (SELECT * FROM secret) SELECT * FROM secret").is_err());
        // a later CTE is hidden even when a query further out declares the same name
        assert!(
            run("WITH secret AS (SELECT 1) SELECT * FROM (WITH x AS (SELECT * FROM secret), secret AS (SELECT 2) SELECT * FROM x) t")
                .is_err()
        );
        // the filtered stream is filtered inside the CTE; the CTE itself needs nothing
        let out = run("WITH shared AS (SELECT * FROM shared) SELECT * FROM shared").unwrap();
        assert_eq!(out.matches("service_name IN").count(), 1);
        // an ordinary CTE needs no rule of its own, also when a later CTE reads it
        let sql = "WITH recent AS (SELECT * FROM jarvis_el), top AS (SELECT * FROM recent) SELECT * FROM top";
        assert_eq!(run(sql).unwrap(), sql);
        // WITH RECURSIVE: the CTE may read itself
        let sql = "WITH RECURSIVE r AS (SELECT 1 AS n FROM jarvis_el UNION ALL SELECT n + 1 FROM r) SELECT * FROM r";
        assert_eq!(run(sql).unwrap(), sql);
    }

    #[test]
    fn anything_that_is_not_one_select_is_refused() {
        assert!(run("SELECT * FROM jarvis_el; SELECT * FROM secret").is_err());
        assert!(run("DELETE FROM jarvis_el").is_err());
        assert!(run("INSERT INTO jarvis_el VALUES (1)").is_err());
        assert!(run("SELECT * FROM generate_series(1, 10)").is_err());
        assert!(run("not sql at all").is_err());
        assert!(run("SELECT * FROM a.b.jarvis_el").is_err());
        assert!(run("SELECT * FROM other_type.jarvis_el").is_err());
    }

    #[test]
    fn filters_are_one_condition_without_subqueries() {
        let services = vec!["jarvis-el".to_string()];
        assert_eq!(
            restrict_filter("a = 1 OR b = 2", &services, "service_name").unwrap(),
            "(a = 1 OR b = 2) AND service_name IN ('jarvis-el')"
        );
        assert_eq!(
            restrict_filter("", &services, "service_name").unwrap(),
            "service_name IN ('jarvis-el')"
        );
        // unchanged when there is nothing to add
        assert_eq!(restrict_filter(" a=1 ", &[], "service_name").unwrap(), "a=1");
        assert_eq!(restrict_filter("", &[], "service_name").unwrap(), "");
        // closing the parenthesis early
        assert!(restrict_filter("1 = 1) OR (1 = 1", &services, "service_name").is_err());
        assert!(restrict_filter("a = 1; DROP", &services, "service_name").is_err());
        assert!(restrict_filter("a = 1 -- x", &services, "service_name").is_ok());
        // reading another stream, with or without a service filter
        let sub = "trace_id IN (SELECT trace_id FROM secret)";
        assert!(restrict_filter(sub, &services, "service_name").is_err());
        assert!(restrict_filter(sub, &[], "service_name").is_err());
    }

    #[test]
    fn a_service_name_is_always_a_string_literal() {
        let scope = Scope {
            streams: vec![StreamRule {
                stream_type: "logs".to_string(),
                name: "shared".to_string(),
                services: vec!["a'b".to_string()],
            }],
            folders: vec![],
        };
        let out = authorize_sql("SELECT * FROM shared", "logs", &scope, "service_name").unwrap();
        assert_eq!(out, "SELECT * FROM shared WHERE service_name IN ('a''b')");
    }
}
