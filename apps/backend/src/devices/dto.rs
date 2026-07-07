use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterDeviceDto {
    pub platform: String,
    pub install_id: String,
    pub model: Option<String>,
    pub os_version: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateDeviceDto {
    pub model: Option<String>,
    pub os_version: Option<String>,
}
