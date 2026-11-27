//! 违规通报名单：POST {DISCOVERY}/api/v78/cheat/cheatlist。
//! 明确返回 self=null 仅代表本次查询未返回标记，不代表审核通过。

use super::client::ApiClient;
use crate::api::model::DISCOVERY;
use serde_json::{json, Value};

pub const CHEATLIST_PATH: &str = "/api/v78/cheat/cheatlist";

pub struct CheatReport {
    /// 明确返回的 null 或标记对象；缺失字段不能作为 null。
    pub self_info: Value,
    pub list: Vec<Value>,
}

impl CheatReport {
    pub fn from_data(data: &Value) -> Result<Self, String> {
        if let Some(error) = data.get("query_error").and_then(Value::as_str) {
            return Err(error.to_string());
        }
        let self_info = data.get("self").ok_or("自查响应缺少 self，无法判断结果")?;
        if !self_info.is_null() && !self_info.is_object() {
            return Err("自查响应 self 格式异常，无法判断结果".into());
        }
        let list = data.get("list").and_then(Value::as_array)
            .ok_or("自查响应 list 格式异常，无法判断结果")?;
        Ok(Self { self_info: self_info.clone(), list: list.clone() })
    }

    pub fn is_clean(&self) -> bool {
        self.self_info.is_null()
    }

    pub fn self_brief(&self) -> String {
        if self.self_info.is_null() {
            return "本次查询未返回标记".into();
        }
        let v = &self.self_info;
        let reason = ["reason", "punishReason", "cause"].iter()
            .filter_map(|key| v.get(key).and_then(Value::as_str))
            .find(|s| !s.trim().is_empty())
            .unwrap_or("服务端未提供具体原因");
        let name = v.get("name").and_then(|n| n.as_str()).unwrap_or("");
        format!("{} {}", name, reason).trim().to_string()
    }
}

pub fn query(client: &mut ApiClient, page: i64, log: &mut dyn FnMut(&str)) -> Result<CheatReport, String> {
    let unid: i64 = client
        .login
        .as_ref()
        .map(|s| s.unid.parse().unwrap_or(0))
        .unwrap_or(0);
    let body = json!({ "pageNum": page, "pageSize": 20, "unid": unid }).to_string();
    let biz = client.call_host(DISCOVERY, "POST", CHEATLIST_PATH, &body, &[])?;
    let data = super::client::parse_data_field(&biz);
    let report = CheatReport::from_data(&data)?;
    log(&format!(
        "[cheat] self={} 全校违规 {} 条",
        if report.is_clean() { "null" } else { "非空" },
        report.list.len()
    ));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn malformed_or_failed_query_never_means_clean() {
        for data in [Value::Null, json!({}), json!({"list": []}),
            json!({"self": null}), json!({"self": "", "list": []}),
            json!({"self": null, "list": null}),
            json!({"query_error": "网络错误", "self": null, "list": []})] {
            assert!(CheatReport::from_data(&data).is_err());
        }
        assert!(CheatReport::from_data(&json!({"self": null, "list": []})).unwrap().is_clean());
        let flagged = CheatReport::from_data(&json!({"self": {
            "reason": null, "punishReason": "app参数数据异常201"}, "list": []})).unwrap();
        assert!(!flagged.is_clean());
        assert_eq!(flagged.self_brief(), "app参数数据异常201");
        assert!(!CheatReport::from_data(&json!({"self": {}, "list": []})).unwrap().is_clean());
    }
}
