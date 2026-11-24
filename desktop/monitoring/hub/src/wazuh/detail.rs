use super::*;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Section {
    Events,
    Integrity,
    Vulnerabilities,
    Software,
    Checks,
}

#[derive(Deserialize)]
pub(crate) struct DetailParams {
    section: Section,
    minutes: Option<u32>,
    end: Option<u64>,
    offset: Option<u32>,
    search: Option<String>,
    severity: Option<String>,
    policy: Option<String>,
}

fn text_filter(fields: &[&str], search: &str) -> Value {
    let mut pattern = String::from("*");
    for letter in search.chars() {
        if matches!(letter, '*' | '?' | '\\') {
            pattern.push('\\');
        }
        pattern.push(letter);
    }
    pattern.push('*');
    let matches: Vec<_> = fields.iter().map(|field| {
        json!({ "wildcard": { (*field): { "value": pattern, "case_insensitive": true } } })
    }).collect();
    json!({ "bool": { "should": matches, "minimum_should_match": 1 } })
}

fn event_search(search: &str) -> Value {
    if search.bytes().all(|byte| byte.is_ascii_digit()) {
        return json!({ "term": { "rule.id": search } });
    }
    let technique = search.to_ascii_uppercase();
    if let Some(number) = technique.strip_prefix('T') {
        let (base, suffix) = number.split_once('.').unwrap_or((number, ""));
        if base.len() == 4
            && base.bytes().all(|byte| byte.is_ascii_digit())
            && (suffix.is_empty()
                || (suffix.len() == 3 && suffix.bytes().all(|byte| byte.is_ascii_digit())))
        {
            return json!({ "term": { "rule.mitre.id": technique } });
        }
    }
    text_filter(
        &["rule.description", "rule.groups", "syscheck.path"],
        search,
    )
}

pub(crate) async fn security_detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<DetailParams>,
) -> ApiResult<Value> {
    let server = state.server(&id).ok_or_else(ApiError::missing)?;
    let wazuh = state
        .wazuh
        .as_ref()
        .ok_or_else(|| ApiError::upstream("Wazuh Manager is not configured"))?;
    let search = params.search.as_deref().unwrap_or_default().trim();
    if search.len() > 160 || search.chars().any(char::is_control) {
        return Err(ApiError::bad(
            "Security search is limited to 160 UTF-8 bytes",
        ));
    }
    let severity = params
        .severity
        .as_deref()
        .map(|requested| {
            LEVELS
                .iter()
                .find(|(name, ..)| *name == requested)
                .ok_or_else(|| ApiError::bad("Unknown severity"))
        })
        .transpose()?;
    let offset = params.offset.unwrap_or_default();
    if offset > MAX_OFFSET {
        return Err(ApiError::bad(
            "Reduce the time window or narrow the search to view more results",
        ));
    }
    let (start, end) = security_range(params.minutes, params.end)?;
    let name = server.wazuh_agent_name.as_deref().unwrap_or(&server.id);
    let agent = enrolled_agent(wazuh, name)
        .await?
        .ok_or_else(ApiError::missing)?;
    let id = endpoint_id(&agent)?;
    let list = match params.section {
        Section::Software | Section::Checks => {
            let path = match params.section {
                Section::Software => format!("/syscollector/{id}/packages"),
                _ => {
                    let policy = params
                        .policy
                        .as_deref()
                        .filter(|policy| {
                            !matches!(*policy, "." | "..") && agent_label_is_valid(policy)
                        })
                        .ok_or_else(|| ApiError::bad("Invalid Wazuh policy ID"))?;
                    format!("/sca/{id}/checks/{policy}")
                }
            };
            let limit = PAGE_SIZE.to_string();
            let offset = offset.to_string();
            let mut query = vec![("limit", limit.as_str()), ("offset", offset.as_str())];
            if !search.is_empty() {
                query.push(("search", search));
            }
            if matches!(params.section, Section::Software) {
                query.extend([
                    ("select", "name,version,architecture"),
                    ("sort", "+name,version,architecture"),
                ]);
            }
            wazuh
                .manager_get(&path, &query)
                .await
                .and_then(manager_list)
        }
        _ => {
            let indexer = wazuh
                .indexer
                .as_ref()
                .ok_or_else(|| ApiError::upstream("Wazuh Indexer is not configured"))?;
            let vulnerabilities = matches!(params.section, Section::Vulnerabilities);
            let (index, mut query) = if vulnerabilities {
                (VULNERABILITIES_INDEX, vulnerability_query(id))
            } else {
                (
                    ALERTS_INDEX,
                    alert_query(id, start, end, matches!(params.section, Section::Integrity)),
                )
            };
            query["size"] = json!(PAGE_SIZE);
            query["from"] = json!(offset);
            let filters = query["query"]["bool"]["filter"]
                .as_array_mut()
                .expect("Security query filter array");
            if let Some((name, lower, upper)) = severity {
                filters.push(if vulnerabilities {
                    vulnerability_severity(name)
                } else {
                    level_filter(*lower, *upper)
                });
            }
            if !search.is_empty() {
                filters.push(if vulnerabilities {
                    text_filter(
                        &["vulnerability.id", "package.name", "package.version"],
                        search,
                    )
                } else {
                    event_search(search)
                });
            }
            index_search(indexer, index, query)
                .await
                .map(IndexResponse::list)
        }
    }
    .map_err(|code| ApiError::upstream(format!("Wazuh security details returned HTTP {code}")))?;
    Ok(Json(
        json!({ "total": list["total"], "items": list["items"], "offset":offset, "pageSize": PAGE_SIZE,
            "hasNext": offset + PAGE_SIZE <= MAX_OFFSET && u64::from(offset + PAGE_SIZE) < list["total"].as_u64().unwrap_or_default(), "end": end }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searches_rule_and_technique_ids_exactly_and_treats_text_as_literal() {
        assert_eq!(event_search("554"), json!({ "term": { "rule.id":"554" }}));
        assert_eq!(
            event_search("t1059.004"),
            json!({ "term": { "rule.mitre.id":"T1059.004" }})
        );
        let query = text_filter(&["rule.description"], "file*?.txt");
        assert_eq!(
            query["bool"]["should"][0]["wildcard"]["rule.description"]["value"],
            r"*file\*\?.txt*"
        );
    }
}
