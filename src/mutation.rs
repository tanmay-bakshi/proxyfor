use crate::utils::base64_encode;

use anyhow::{anyhow, bail, Context as _, Result};
use base64::Engine as _;
use boa_engine::{
    Context as JsContext,
    JsResult,
    JsString,
    JsValue,
    NativeFunction,
    Source,
    js_string,
    object::{ObjectInitializer, builtins::JsArray},
    property::{Attribute, PropertyKey},
};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde::Deserialize;
use std::{collections::HashSet, fs, path::Path};

pub const REQUEST_MUTATION_FUNCTION_NAME: &str = "mutateRequest";
pub const JS_LOG_PREFIX: &str = "[proxyfor-js]";

const JS_LOG_PREFIX_GLOBAL_KEY: JsString = js_string!("__proxyfor_js_log_prefix");
const JS_RULE_LABEL_GLOBAL_KEY: JsString = js_string!("__proxyfor_js_rule_label");

#[derive(Debug, Clone)]
pub struct MutableHttpRequest {
    pub method: Method,
    pub path: String,
    pub query: Option<String>,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct InterceptedHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct RequestMutator {
    rules: Vec<RequestMutationRule>,
}

impl RequestMutator {
    pub fn from_yaml_path(path: &Path) -> Result<Self> {
        let data = fs::read_to_string(path)
            .with_context(|| format!("Failed to read request mutation config '{}'", path.display()))?;
        Self::from_yaml_str(&data)
            .with_context(|| format!("Failed to parse request mutation config '{}'", path.display()))
    }

    pub fn from_yaml_str(yaml: &str) -> Result<Self> {
        let yaml_rules: Vec<YamlRule> =
            serde_yaml::from_str(yaml).context("Request mutation config is not valid YAML")?;

        let mut seen: HashSet<(String, String)> = HashSet::new();
        let mut rules: Vec<RequestMutationRule> = Vec::with_capacity(yaml_rules.len());

        for (idx0, yaml_rule) in yaml_rules.into_iter().enumerate() {
            let idx_1b = idx0 + 1;
            let intercept_method = yaml_rule.intercept.method.trim().to_string();
            let intercept_path = yaml_rule.intercept.path.trim().to_string();

            if intercept_method.is_empty() {
                bail!("Rule #{idx_1b}: intercept.method cannot be empty");
            }
            if intercept_path.is_empty() {
                bail!("Rule #{idx_1b}: intercept.path cannot be empty");
            }

            let dedupe_key = (intercept_method.to_ascii_uppercase(), intercept_path.clone());
            if !seen.insert(dedupe_key.clone()) {
                bail!(
                    "Duplicate intercept rule: method='{}', path='{}'",
                    dedupe_key.0,
                    dedupe_key.1
                );
            }

            let rule = RequestMutationRule {
                intercept_method_pattern: intercept_method,
                intercept_path_pattern: intercept_path,
                js_code: yaml_rule.mutation,
            };

            validate_rule_js_code(&rule, idx_1b)?;
            rules.push(rule);
        }

        Ok(Self { rules })
    }

    pub fn any_rule_matches(&self, req: &MutableHttpRequest) -> bool {
        self.any_rule_matches_method_path(req.method.as_str(), req.path.as_str())
    }

    pub fn any_rule_matches_method_path(&self, method: &str, path: &str) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.matches_method_path(method, path))
    }

    pub fn apply_in_place(&self, req: &mut MutableHttpRequest) -> Result<Option<InterceptedHttpResponse>> {
        for (idx0, rule) in self.rules.iter().enumerate() {
            if !rule.matches_method_path(req.method.as_str(), req.path.as_str()) {
                continue;
            }
            let idx_1b = idx0 + 1;
            let response = apply_rule_js_code(rule, idx_1b, req)
                .with_context(|| format!("Request mutation rule #{idx_1b} failed"))?;
            if response.is_some() {
                return Ok(response);
            }
        }
        Ok(None)
    }
}

#[derive(Debug, Clone)]
struct RequestMutationRule {
    intercept_method_pattern: String,
    intercept_path_pattern: String,
    js_code: String,
}

impl RequestMutationRule {
    fn label(&self, idx_1b: usize) -> String {
        format!(
            "#{idx_1b} {} {}",
            self.intercept_method_pattern, self.intercept_path_pattern
        )
    }

    fn matches_method_path(&self, method: &str, path: &str) -> bool {
        wildcard_match(
            &self.intercept_method_pattern.to_ascii_uppercase(),
            &method.to_ascii_uppercase(),
        ) && wildcard_match(&self.intercept_path_pattern, path)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlRule {
    intercept: YamlInterceptRule,
    mutation: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlInterceptRule {
    path: String,
    method: String,
}

fn validate_rule_js_code(rule: &RequestMutationRule, idx_1b: usize) -> Result<()> {
    let rule_label = rule.label(idx_1b);
    let mut context = build_js_context(&rule_label)?;
    context
        .eval(Source::from_bytes(rule.js_code.as_bytes()))
        .map_err(|err| anyhow!("JS parse/eval error in {rule_label}: {err}"))?;

    let value = context
        .global_object()
        .get(js_string!(REQUEST_MUTATION_FUNCTION_NAME), &mut context)
        .map_err(|err| anyhow!("Failed to access '{REQUEST_MUTATION_FUNCTION_NAME}' in {rule_label}: {err}"))?;
    let Some(obj) = value.as_object() else {
        bail!(
            "JS code in {rule_label} must define a function named '{REQUEST_MUTATION_FUNCTION_NAME}'"
        );
    };
    if obj.is_callable() {
        return Ok(());
    }
    bail!(
        "JS code in {rule_label} must define a callable '{REQUEST_MUTATION_FUNCTION_NAME}' function"
    );
}

fn apply_rule_js_code(
    rule: &RequestMutationRule,
    idx_1b: usize,
    req: &mut MutableHttpRequest,
) -> Result<Option<InterceptedHttpResponse>> {
    let rule_label = rule.label(idx_1b);
    let original_body: Vec<u8> = req.body.clone();
    let original_body_base64 = base64_encode(&original_body);
    let original_body_utf8 = std::str::from_utf8(&original_body).ok().map(|v| v.to_string());

    let mut context = build_js_context(&rule_label)?;
    context
        .eval(Source::from_bytes(rule.js_code.as_bytes()))
        .map_err(|err| anyhow!("JS parse/eval error in {rule_label}: {err}"))?;

    let function_value = context
        .global_object()
        .get(js_string!(REQUEST_MUTATION_FUNCTION_NAME), &mut context)
        .map_err(|err| anyhow!("Failed to access '{REQUEST_MUTATION_FUNCTION_NAME}' in {rule_label}: {err}"))?;

    let function_obj = function_value.as_object().ok_or_else(|| {
        anyhow!("'{REQUEST_MUTATION_FUNCTION_NAME}' is not an object in {rule_label}")
    })?;
    if !function_obj.is_callable() {
        bail!("'{REQUEST_MUTATION_FUNCTION_NAME}' is not callable in {rule_label}");
    }

    let request_obj = request_to_js_object(req, &original_body_base64, original_body_utf8.as_deref(), &mut context)?;
    let result = function_obj
        .call(&JsValue::undefined(), &[request_obj.clone().into()], &mut context)
        .map_err(|err| anyhow!("JS error in {rule_label}: {err}"))?;

    let mut response: Option<InterceptedHttpResponse> = None;
    let mutated_request_source = if result.is_undefined() {
        request_obj.clone()
    } else if let Some(result_obj) = result.as_object() {
        let status_value = result_obj
            .get(js_string!("status"), &mut context)
            .map_err(|err| anyhow!("Failed to read response status in {rule_label}: {err}"))?;
        if !status_value.is_null() && !status_value.is_undefined() {
            response = Some(
                js_object_to_http_response(&result_obj, &mut context)
                    .map_err(|err| anyhow!("Invalid intercepted response in {rule_label}: {err}"))?,
            );
            request_obj.clone()
        } else {
            result_obj.clone()
        }
    } else {
        bail!(
            "'{REQUEST_MUTATION_FUNCTION_NAME}' in {rule_label} must return an object or undefined"
        );
    };

    js_object_to_request(
        &mutated_request_source,
        &original_body,
        &original_body_base64,
        original_body_utf8.as_deref(),
        req,
        &mut context,
    )
    .map_err(|err| anyhow!("Invalid mutated request object in {rule_label}: {err}"))?;

    Ok(response)
}

fn build_js_context(rule_label: &str) -> Result<JsContext> {
    let mut context = JsContext::default();
    context
        .register_global_property(JS_LOG_PREFIX_GLOBAL_KEY.clone(), js_string!(JS_LOG_PREFIX), Attribute::all())
        .map_err(|err| anyhow!("Failed to initialize JS runtime: {err}"))?;
    context
        .register_global_property(JS_RULE_LABEL_GLOBAL_KEY.clone(), JsString::from(rule_label), Attribute::all())
        .map_err(|err| anyhow!("Failed to initialize JS runtime: {err}"))?;

    let console = {
        let mut initializer = ObjectInitializer::new(&mut context);
        initializer
            .function(NativeFunction::from_fn_ptr(console_log), js_string!("log"), 1)
            .function(NativeFunction::from_fn_ptr(console_info), js_string!("info"), 1)
            .function(NativeFunction::from_fn_ptr(console_warn), js_string!("warn"), 1)
            .function(NativeFunction::from_fn_ptr(console_error), js_string!("error"), 1)
            .build()
    };

    context
        .register_global_property(js_string!("console"), console, Attribute::all())
        .map_err(|err| anyhow!("Failed to initialize JS runtime: {err}"))?;

    Ok(context)
}

fn console_log(this: &JsValue, args: &[JsValue], context: &mut JsContext) -> JsResult<JsValue> {
    console_print(this, args, context, JsConsoleLevel::Log)
}

fn console_info(this: &JsValue, args: &[JsValue], context: &mut JsContext) -> JsResult<JsValue> {
    console_print(this, args, context, JsConsoleLevel::Info)
}

fn console_warn(this: &JsValue, args: &[JsValue], context: &mut JsContext) -> JsResult<JsValue> {
    console_print(this, args, context, JsConsoleLevel::Warn)
}

fn console_error(this: &JsValue, args: &[JsValue], context: &mut JsContext) -> JsResult<JsValue> {
    console_print(this, args, context, JsConsoleLevel::Error)
}

#[derive(Debug, Clone, Copy)]
enum JsConsoleLevel {
    Log,
    Info,
    Warn,
    Error,
}

fn console_print(
    _this: &JsValue,
    args: &[JsValue],
    context: &mut JsContext,
    level: JsConsoleLevel,
) -> JsResult<JsValue> {
    let prefix_value = context
        .global_object()
        .get(JS_LOG_PREFIX_GLOBAL_KEY.clone(), context)
        .unwrap_or_else(|_| JsValue::undefined());
    let rule_value = context
        .global_object()
        .get(JS_RULE_LABEL_GLOBAL_KEY.clone(), context)
        .unwrap_or_else(|_| JsValue::undefined());

    let prefix = prefix_value
        .to_string(context)
        .map(|v| v.to_std_string_escaped())
        .unwrap_or_else(|_| JS_LOG_PREFIX.to_string());
    let rule_label = rule_value
        .to_string(context)
        .map(|v| v.to_std_string_escaped())
        .unwrap_or_default();

    let mut rendered: Vec<String> = Vec::with_capacity(args.len());
    for arg in args {
        let value = arg
            .to_string(context)
            .map(|v| v.to_std_string_escaped())
            .unwrap_or_else(|_| "<unprintable>".to_string());
        rendered.push(value);
    }
    let message = rendered.join(" ");

    match level {
        JsConsoleLevel::Log | JsConsoleLevel::Info | JsConsoleLevel::Warn | JsConsoleLevel::Error => {
            eprintln!("{prefix} {rule_label} {message}");
        }
    }

    Ok(JsValue::undefined())
}

fn request_to_js_object(
    req: &MutableHttpRequest,
    body_base64: &str,
    body_utf8: Option<&str>,
    context: &mut JsContext,
) -> Result<boa_engine::object::JsObject> {
    let headers_obj = {
        let mut header_groups: Vec<(String, Vec<String>)> = Vec::new();
        for name in req.headers.keys() {
            let key = name.as_str().to_ascii_lowercase();
            let values = req
                .headers
                .get_all(name)
                .iter()
                .map(|v| String::from_utf8_lossy(v.as_bytes()).to_string())
                .collect::<Vec<String>>();
            header_groups.push((key, values));
        }

        let mut properties: Vec<(JsString, JsValue)> = Vec::with_capacity(header_groups.len());
        for (key, values) in header_groups {
            let value = if values.len() == 1 {
                JsValue::from(JsString::from(values[0].as_str()))
            } else {
                JsValue::from(JsArray::from_iter(
                    values
                        .into_iter()
                        .map(JsString::from)
                        .map(JsValue::from),
                    context,
                ))
            };
            properties.push((JsString::from(key), value));
        }

        let mut initializer = ObjectInitializer::new(context);
        for (key, value) in properties {
            initializer.property(key, value, Attribute::all());
        }
        initializer.build()
    };

    let body_is_utf8 = body_utf8.is_some();

    let mut initializer = ObjectInitializer::new(context);
    initializer
        .property(js_string!("method"), JsString::from(req.method.as_str()), Attribute::all())
        .property(js_string!("path"), JsString::from(req.path.as_str()), Attribute::all())
        .property(
            js_string!("query"),
            req.query
                .as_ref()
                .map(|v| JsValue::from(JsString::from(v.as_str())))
                .unwrap_or_else(JsValue::null),
            Attribute::all(),
        )
        .property(js_string!("headers"), headers_obj, Attribute::all())
        .property(js_string!("body_base64"), JsString::from(body_base64), Attribute::all())
        .property(
            js_string!("body"),
            body_utf8
                .map(|v| JsValue::from(JsString::from(v)))
                .unwrap_or_else(JsValue::null),
            Attribute::all(),
        )
        .property(js_string!("body_is_utf8"), body_is_utf8, Attribute::all());

    Ok(initializer.build())
}

fn js_object_to_request(
    obj: &boa_engine::object::JsObject,
    original_body: &[u8],
    original_body_base64: &str,
    original_body_utf8: Option<&str>,
    req: &mut MutableHttpRequest,
    context: &mut JsContext,
) -> Result<()> {
    let method_value = obj
        .get(js_string!("method"), context)
        .map_err(|err| anyhow!("Failed to read method: {err}"))?;
    let method = method_value
        .to_string(context)
        .map(|v| v.to_std_string_escaped())
        .map_err(|err| anyhow!("Invalid method: {err}"))?;

    req.method = Method::from_bytes(method.as_bytes())
        .map_err(|err| anyhow!("Invalid HTTP method '{method}': {err}"))?;

    let path_value = obj
        .get(js_string!("path"), context)
        .map_err(|err| anyhow!("Failed to read path: {err}"))?;
    let path = path_value
        .to_string(context)
        .map(|v| v.to_std_string_escaped())
        .map_err(|err| anyhow!("Invalid path: {err}"))?;
    req.path = path;

    let query_value = obj
        .get(js_string!("query"), context)
        .map_err(|err| anyhow!("Failed to read query: {err}"))?;
    if query_value.is_null() || query_value.is_undefined() {
        req.query = None;
    } else {
        let query = query_value
            .to_string(context)
            .map(|v| v.to_std_string_escaped())
            .map_err(|err| anyhow!("Invalid query: {err}"))?;
        req.query = Some(query);
    }

    let headers_value = obj
        .get(js_string!("headers"), context)
        .map_err(|err| anyhow!("Failed to read headers: {err}"))?;
    let headers_obj = headers_value
        .as_object()
        .ok_or_else(|| anyhow!("headers must be an object"))?;
    req.headers = js_object_to_header_map(&headers_obj, context)?;

    req.body = js_object_to_body(obj, original_body, original_body_base64, original_body_utf8, context)?;

    Ok(())
}

fn js_object_to_header_map(obj: &boa_engine::object::JsObject, context: &mut JsContext) -> Result<HeaderMap> {
    let mut headers: HeaderMap = HeaderMap::new();
    let keys = obj
        .own_property_keys(context)
        .map_err(|err| anyhow!("Failed to iterate headers: {err}"))?;

    for key in keys {
        let PropertyKey::String(key) = key else {
            continue;
        };
        let key_str = key.to_std_string_escaped();
        let header_name_str = key_str.to_ascii_lowercase();
        let header_name: http::header::HeaderName = header_name_str
            .parse()
            .map_err(|err| anyhow!("Invalid header name '{key_str}': {err}"))?;
        let value = obj
            .get(key.clone(), context)
            .map_err(|err| anyhow!("Failed to read header '{key_str}': {err}"))?;
        if value.is_null() || value.is_undefined() {
            continue;
        }

        let mut values: Vec<String> = Vec::new();

        if let Some(value_obj) = value.as_object() {
            if value_obj.is_array() {
                let array = JsArray::from_object(value_obj.clone())
                    .map_err(|err| anyhow!("Header '{key_str}' must be a string or string[]: {err}"))?;
                let len = array.length(context).map_err(|err| anyhow!("Header '{key_str}' array length error: {err}"))?;
                for idx in 0..len {
                    let item = array.at(idx as i64, context)
                        .map_err(|err| anyhow!("Header '{key_str}[{idx}]' read error: {err}"))?;
                    let item_str = item.to_string(context)
                        .map(|v| v.to_std_string_escaped())
                        .map_err(|err| anyhow!("Header '{key_str}[{idx}]' must be a string: {err}"))?;
                    values.push(item_str);
                }
            } else {
                let string_value = value
                    .to_string(context)
                    .map(|v| v.to_std_string_escaped())
                    .map_err(|err| anyhow!("Header '{key_str}' must be a string: {err}"))?;
                values.push(string_value);
            }
        } else {
            let string_value = value
                .to_string(context)
                .map(|v| v.to_std_string_escaped())
                .map_err(|err| anyhow!("Header '{key_str}' must be a string: {err}"))?;
            values.push(string_value);
        }

        if values.is_empty() {
            continue;
        }

        for header_value in values {
            let hv = HeaderValue::from_str(&header_value)
                .map_err(|err| anyhow!("Invalid value for header '{key_str}': {err}"))?;
            headers.append(header_name.clone(), hv);
        }
    }

    Ok(headers)
}

fn js_object_to_body(
    obj: &boa_engine::object::JsObject,
    original_body: &[u8],
    original_body_base64: &str,
    original_body_utf8: Option<&str>,
    context: &mut JsContext,
) -> Result<Vec<u8>> {
    let body_base64_value = obj
        .get(js_string!("body_base64"), context)
        .unwrap_or_else(|_| JsValue::undefined());
    let body_value = obj.get(js_string!("body"), context).unwrap_or_else(|_| JsValue::undefined());

    if !body_base64_value.is_null() && !body_base64_value.is_undefined() {
        let base64_value = body_base64_value
            .to_string(context)
            .map(|v| v.to_std_string_escaped())
            .map_err(|err| anyhow!("Invalid body_base64: {err}"))?;
        if base64_value != original_body_base64 {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(base64_value.as_bytes())
                .map_err(|err| anyhow!("body_base64 is not valid base64: {err}"))?;
            return Ok(decoded);
        }
    }

    if body_value.is_null() || body_value.is_undefined() {
        return Ok(original_body.to_vec());
    }

    let body_str = body_value
        .to_string(context)
        .map(|v| v.to_std_string_escaped())
        .map_err(|err| anyhow!("Invalid body: {err}"))?;

    if let Some(original_body_utf8) = original_body_utf8 {
        if body_str == original_body_utf8 {
            return Ok(original_body.to_vec());
        }
    }

    Ok(body_str.into_bytes())
}

fn js_object_to_http_response(
    obj: &boa_engine::object::JsObject,
    context: &mut JsContext,
) -> Result<InterceptedHttpResponse> {
    let status_value = obj
        .get(js_string!("status"), context)
        .map_err(|err| anyhow!("Failed to read status: {err}"))?;
    if status_value.is_null() || status_value.is_undefined() {
        bail!("Response object must include a numeric 'status' field");
    }

    let status_number = status_value
        .to_number(context)
        .map_err(|err| anyhow!("Invalid status: {err}"))?;
    if !status_number.is_finite() {
        bail!("Invalid status: must be a finite number");
    }
    if status_number.fract() != 0.0 {
        bail!("Invalid status: must be an integer");
    }
    if status_number < 100.0 || status_number > 599.0 {
        bail!("Invalid status: must be between 100 and 599");
    }

    let status_code_u16 = status_number as u16;
    let status = StatusCode::from_u16(status_code_u16)
        .map_err(|err| anyhow!("Invalid status code {status_code_u16}: {err}"))?;

    let headers = {
        let headers_value = obj
            .get(js_string!("headers"), context)
            .unwrap_or_else(|_| JsValue::undefined());
        if headers_value.is_null() || headers_value.is_undefined() {
            HeaderMap::new()
        } else {
            let headers_obj = headers_value
                .as_object()
                .ok_or_else(|| anyhow!("headers must be an object"))?;
            js_object_to_header_map(&headers_obj, context)?
        }
    };

    let body = js_object_to_response_body(obj, context)?;

    Ok(InterceptedHttpResponse {
        status,
        headers,
        body,
    })
}

fn js_object_to_response_body(obj: &boa_engine::object::JsObject, context: &mut JsContext) -> Result<Vec<u8>> {
    let body_base64_value = obj
        .get(js_string!("body_base64"), context)
        .unwrap_or_else(|_| JsValue::undefined());
    if !body_base64_value.is_null() && !body_base64_value.is_undefined() {
        let base64_value = body_base64_value
            .to_string(context)
            .map(|v| v.to_std_string_escaped())
            .map_err(|err| anyhow!("Invalid body_base64: {err}"))?;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(base64_value.as_bytes())
            .map_err(|err| anyhow!("body_base64 is not valid base64: {err}"))?;
        return Ok(decoded);
    }

    let body_value = obj
        .get(js_string!("body"), context)
        .unwrap_or_else(|_| JsValue::undefined());
    if body_value.is_null() || body_value.is_undefined() {
        return Ok(Vec::new());
    }

    let body_str = body_value
        .to_string(context)
        .map(|v| v.to_std_string_escaped())
        .map_err(|err| anyhow!("Invalid body: {err}"))?;
    Ok(body_str.into_bytes())
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    let pattern = pattern.as_bytes();
    let value = value.as_bytes();

    let mut pattern_i: usize = 0;
    let mut value_i: usize = 0;
    let mut star_pattern_i: Option<usize> = None;
    let mut star_value_i: usize = 0;

    while value_i < value.len() {
        let pattern_matches = pattern_i < pattern.len()
            && (pattern[pattern_i] == value[value_i] || pattern[pattern_i] == b'?');
        if pattern_matches {
            pattern_i += 1;
            value_i += 1;
            continue;
        }

        if pattern_i < pattern.len() && pattern[pattern_i] == b'*' {
            star_pattern_i = Some(pattern_i);
            pattern_i += 1;
            star_value_i = value_i;
            continue;
        }

        if let Some(star_pattern_i) = star_pattern_i {
            pattern_i = star_pattern_i + 1;
            star_value_i += 1;
            value_i = star_value_i;
            continue;
        }

        return false;
    }

    while pattern_i < pattern.len() && pattern[pattern_i] == b'*' {
        pattern_i += 1;
    }
    pattern_i == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wildcard_match() {
        assert!(wildcard_match("*", "POST"));
        assert!(wildcard_match("P*", "POST"));
        assert!(wildcard_match("PO?T", "POST"));
        assert!(!wildcard_match("GET", "POST"));
        assert!(wildcard_match("/foo/*", "/foo/bar"));
        assert!(wildcard_match("/foo/*", "/foo/bar/baz"));
        assert!(!wildcard_match("/foo/*", "/bar"));
    }
}
