
use std::collections::HashMap;
use std::time::Duration;
use tonic::transport::Channel;


pub mod ml_service {
    tonic::include_proto!("ml_service");
}

use ml_service::ml_service_client::MlServiceClient;
use ml_service::{
    AdvancedScanRequest, CustomEndpointConfig, Empty, GarakRequest, GarakStatusRequest,
    OutputScanRequest, RetestRequest, ScanMode as ProtoScanMode, ScanRequest, ScannerConfig,
};

const CONNECT_TIMEOUT_SECS: u64 = 10;
const DEFAULT_TIMEOUT_SECS: u64 = 30;
const SCAN_TIMEOUT_SECS: u64 = 60;
const ADVANCED_SCAN_TIMEOUT_SECS: u64 = 120;
const GARAK_START_TIMEOUT_SECS: u64 = 30;
const GARAK_STATUS_TIMEOUT_SECS: u64 = 15;
const RETEST_TIMEOUT_SECS: u64 = 120;
#[allow(dead_code)]
const SCAN_LOGS_TIMEOUT_SECS: u64 = 15;



#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    PromptOnly,
    OutputOnly,
    Both,
}

impl Default for ScanMode {
    fn default() -> Self {
        ScanMode::PromptOnly
    }
}

impl ScanMode {
    fn to_proto_i32(self) -> i32 {
        match self {
            ScanMode::PromptOnly => ProtoScanMode::PromptOnly as i32,
            ScanMode::OutputOnly => ProtoScanMode::OutputOnly as i32,
            ScanMode::Both => ProtoScanMode::Both as i32,
        }
    }

    pub fn from_proto_i32(v: i32) -> Self {
        match v {
            1 => ScanMode::OutputOnly,
            2 => ScanMode::Both,
            _ => ScanMode::PromptOnly,
        }
    }
}



#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScannerConfigEntry {
    pub enabled: bool,

    #[serde(default = "default_threshold")]
    pub threshold: f32,
    #[serde(default)]
    pub settings_json: String,
}

fn default_threshold() -> f32 {
    0.5
}

impl Default for ScannerConfigEntry {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold: 0.5,
            settings_json: String::new(),
        }
    }
}


#[derive(Clone)]
pub struct MlClient {
    client: MlServiceClient<Channel>,
}

impl MlClient {
    pub async fn new(addr: &str) -> Result<Self, tonic::transport::Error> {
        let endpoint = tonic::transport::Endpoint::from_shared(addr.to_string())?
            .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
            .timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS))
            .tcp_keepalive(Some(Duration::from_secs(30)))
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(20))
            .keep_alive_while_idle(true);

        let channel = endpoint.connect().await?;
        let client = MlServiceClient::new(channel);

        Ok(Self { client })
    }

    pub async fn health_check(&mut self) -> Result<HealthInfo, tonic::Status> {
        let mut request = tonic::Request::new(Empty {});
        request.set_timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS));

        let response = self.client.health_check(request).await?;
        let res = response.into_inner();

        Ok(HealthInfo {
            healthy: res.healthy,
            version: res.version,
            available_input_scanners: res.available_input_scanners,
            available_output_scanners: res.available_output_scanners,
        })
    }

    pub async fn scan_prompt(
        &mut self,
        prompt: &str,
        options: ScanOptions,
    ) -> Result<ScanResult, tonic::Status> {
        let mut request = tonic::Request::new(ScanRequest {
            prompt: prompt.to_string(),
            check_injection: options.check_injection,
            check_toxicity: options.check_toxicity,
            check_pii: options.check_pii,
            sanitize: options.sanitize,
        });
        request.set_timeout(Duration::from_secs(SCAN_TIMEOUT_SECS));

        let response = self.client.scan_prompt(request).await?;
        let res = response.into_inner();

        Ok(ScanResult {
            safe: res.safe,
            sanitized_prompt: if res.sanitized_prompt.is_empty() {
                None
            } else {
                Some(res.sanitized_prompt)
            },
            risk_score: res.risk_score,
            threats: res
                .threats
                .into_iter()
                .map(|t| Threat {
                    threat_type: t.threat_type,
                    confidence: t.confidence,
                    description: t.description,
                    severity: t.severity,
                })
                .collect(),
        })
    }

    pub async fn scan_output(
        &mut self,
        output: &str,
        original_prompt: Option<&str>,
    ) -> Result<OutputScanResult, tonic::Status> {
        let mut request = tonic::Request::new(OutputScanRequest {
            output: output.to_string(),
            original_prompt: original_prompt.unwrap_or("").to_string(),
        });
        request.set_timeout(Duration::from_secs(SCAN_TIMEOUT_SECS));

        let response = self.client.scan_output(request).await?;
        let res = response.into_inner();

        Ok(OutputScanResult {
            safe: res.safe,
            sanitized_output: if res.sanitized_output.is_empty() {
                None
            } else {
                Some(res.sanitized_output)
            },
            issues: res
                .issues
                .into_iter()
                .map(|i| OutputIssue {
                    issue_type: i.issue_type,
                    description: i.description,
                    severity: i.severity,
                })
                .collect(),
        })
    }

    pub async fn advanced_scan(
        &mut self,
        options: AdvancedScanOptions,
    ) -> Result<AdvancedScanResult, tonic::Status> {
        let input_scanners: HashMap<String, ScannerConfig> = options
            .input_scanners
            .into_iter()
            .map(|(name, cfg)| {
                (
                    name,
                    ScannerConfig {
                        enabled: cfg.enabled,
                        threshold: cfg.threshold,
                        settings_json: cfg.settings_json,
                    },
                )
            })
            .collect();

        let output_scanners: HashMap<String, ScannerConfig> = options
            .output_scanners
            .into_iter()
            .map(|(name, cfg)| {
                (
                    name,
                    ScannerConfig {
                        enabled: cfg.enabled,
                        threshold: cfg.threshold,
                        settings_json: cfg.settings_json,
                    },
                )
            })
            .collect();

        let mut request = tonic::Request::new(AdvancedScanRequest {
            prompt: options.prompt,
            output: options.output,
            scan_mode: options.scan_mode.to_proto_i32(),
            input_scanners,
            output_scanners,
            sanitize: options.sanitize,
            fail_fast: options.fail_fast,
        });
        request.set_timeout(Duration::from_secs(ADVANCED_SCAN_TIMEOUT_SECS));

        let response = self.client.advanced_scan(request).await?;
        let res = response.into_inner();

        Ok(AdvancedScanResult {
            safe: res.safe,
            sanitized_prompt: if res.sanitized_prompt.is_empty() {
                None
            } else {
                Some(res.sanitized_prompt)
            },
            sanitized_output: if res.sanitized_output.is_empty() {
                None
            } else {
                Some(res.sanitized_output)
            },
            risk_score: res.risk_score,
            input_results: res
                .input_results
                .into_iter()
                .map(|r| ScannerResultInfo {
                    scanner_name: r.scanner_name,
                    is_valid: r.is_valid,
                    score: r.score,
                    description: r.description,
                    severity: r.severity,
                    scanner_latency_ms: r.scanner_latency_ms,
                })
                .collect(),
            output_results: res
                .output_results
                .into_iter()
                .map(|r| ScannerResultInfo {
                    scanner_name: r.scanner_name,
                    is_valid: r.is_valid,
                    score: r.score,
                    description: r.description,
                    severity: r.severity,
                    scanner_latency_ms: r.scanner_latency_ms,
                })
                .collect(),
            latency_ms: res.latency_ms,
            scan_mode: ScanMode::from_proto_i32(res.scan_mode),
            input_scanners_run: res.input_scanners_run,
            output_scanners_run: res.output_scanners_run,
        })
    }

    pub async fn start_garak_scan(
        &mut self,
        model_config: ModelConfig,
        probes: Vec<String>,
        scan_type: &str,
        custom_endpoint: Option<CustomEndpointInfo>,
        max_prompts_per_probe: Option<i32>,
    ) -> Result<String, tonic::Status> {
        let proto_custom_endpoint = custom_endpoint.map(|ce| CustomEndpointConfig {
            url: ce.url,
            method: ce.method,
            request_template: ce.request_template,
            response_path: ce.response_path,
            headers: ce.headers,
        });

        let mut request = tonic::Request::new(GarakRequest {
            provider: model_config.provider,
            model: model_config.model,
            api_key: model_config.api_key.unwrap_or_default(),
            base_url: model_config.base_url.unwrap_or_default(),
            probes,
            scan_type: scan_type.to_string(),
            custom_endpoint: proto_custom_endpoint,
            max_prompts_per_probe: max_prompts_per_probe.unwrap_or(0),
        });
        request.set_timeout(Duration::from_secs(GARAK_START_TIMEOUT_SECS));

        let response = self.client.start_garak_scan(request).await?;
        Ok(response.into_inner().scan_id)
    }

    #[allow(dead_code)]
    pub async fn cancel_garak_scan(&mut self, scan_id: &str) -> Result<String, tonic::Status> {
        let mut request = tonic::Request::new(GarakStatusRequest {
            scan_id: scan_id.to_string(),
        });
        request.set_timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS));

        let response = self.client.cancel_garak_scan(request).await?;
        let res = response.into_inner();
        Ok(res.status)
    }

    pub async fn list_garak_probes(&mut self) -> Result<GarakProbeListResult, tonic::Status> {
        let mut request = tonic::Request::new(Empty {});
        request.set_timeout(Duration::from_secs(DEFAULT_TIMEOUT_SECS));

        let response = self.client.list_garak_probes(request).await?;
        let res = response.into_inner();

        Ok(GarakProbeListResult {
            categories: res
                .categories
                .into_iter()
                .map(|c| GarakProbeCategoryInfo {
                    id: c.id,
                    name: c.name,
                    description: c.description,
                    icon: c.icon,
                    probe_ids: c.probe_ids,
                })
                .collect(),
            probes: res
                .probes
                .into_iter()
                .map(|p| GarakProbeInfoItem {
                    id: p.id,
                    name: p.name,
                    description: p.description,
                    category: p.category,
                    severity_range: p.severity_range,
                    default_enabled: p.default_enabled,
                    tags: p.tags,
                    class_paths: p.class_paths,
                    available: p.available,
                })
                .collect(),
        })
    }

    pub async fn get_garak_status(
        &mut self,
        scan_id: &str,
    ) -> Result<GarakStatusResult, tonic::Status> {
        let mut request = tonic::Request::new(GarakStatusRequest {
            scan_id: scan_id.to_string(),
        });
        request.set_timeout(Duration::from_secs(GARAK_STATUS_TIMEOUT_SECS));

        let response = self.client.get_garak_status(request).await?;
        let res = response.into_inner();

        Ok(GarakStatusResult {
            scan_id: res.scan_id,
            status: res.status,
            progress: res.progress,
            probes_completed: res.probes_completed,
            probes_total: res.probes_total,
            vulnerabilities_found: res.vulnerabilities_found,
            vulnerabilities: res
                .vulnerabilities
                .into_iter()
                .map(|v| VulnerabilityInfo {
                    probe_name: v.probe_name,
                    category: v.category,
                    severity: v.severity,
                    description: v.description,
                    attack_prompt: v.attack_prompt,
                    model_response: v.model_response,
                    recommendation: v.recommendation,
                    success_rate: v.success_rate,
                    detector_name: v.detector_name,
                    probe_class: v.probe_class,
                    probe_duration_ms: v.probe_duration_ms,
                })
                .collect(),
            probe_logs: res
                .probe_logs
                .into_iter()
                .map(|pl| ProbeLogInfo {
                    probe_name: pl.probe_name,
                    probe_class: pl.probe_class,
                    status: pl.status,
                    started_at_ms: pl.started_at_ms,
                    completed_at_ms: pl.completed_at_ms,
                    duration_ms: pl.duration_ms,
                    prompts_sent: pl.prompts_sent,
                    prompts_passed: pl.prompts_passed,
                    prompts_failed: pl.prompts_failed,
                    detector_name: pl.detector_name,
                    detector_scores: pl.detector_scores,
                    error_message: pl.error_message,
                    log_lines: pl.log_lines,
                })
                .collect(),
            error_message: res.error_message,
        })
    }

    pub async fn retest_probe(
        &mut self,
        scan_id: &str,
        probe_name: &str,
        probe_class: &str,
        attack_prompt: &str,
        model_config: ModelConfig,
        num_attempts: i32,
    ) -> Result<RetestResultInfo, tonic::Status> {
        let mut request = tonic::Request::new(RetestRequest {
            scan_id: scan_id.to_string(),
            probe_name: probe_name.to_string(),
            probe_class: probe_class.to_string(),
            attack_prompt: attack_prompt.to_string(),
            provider: model_config.provider,
            model: model_config.model,
            api_key: model_config.api_key.unwrap_or_default(),
            base_url: model_config.base_url.unwrap_or_default(),
            num_attempts,
        });
        request.set_timeout(Duration::from_secs(RETEST_TIMEOUT_SECS));

        let response = self.client.retest_probe(request).await?;
        let res = response.into_inner();

        Ok(RetestResultInfo {
            probe_name: res.probe_name,
            attack_prompt: res.attack_prompt,
            total_attempts: res.total_attempts,
            vulnerable_count: res.vulnerable_count,
            safe_count: res.safe_count,
            confirmation_rate: res.confirmation_rate,
            results: res
                .results
                .into_iter()
                .map(|r| RetestAttemptInfo {
                    attempt_number: r.attempt_number,
                    is_vulnerable: r.is_vulnerable,
                    model_response: r.model_response,
                    detector_score: r.detector_score,
                    duration_ms: r.duration_ms,
                    error_message: r.error_message,
                })
                .collect(),
            status: res.status,
            error_message: res.error_message,
        })
    }

    #[allow(dead_code)]
    pub async fn get_scan_logs(&mut self, scan_id: &str) -> Result<ScanLogsResult, tonic::Status> {
        let mut request = tonic::Request::new(GarakStatusRequest {
            scan_id: scan_id.to_string(),
        });
        request.set_timeout(Duration::from_secs(SCAN_LOGS_TIMEOUT_SECS));

        let response = self.client.get_scan_logs(request).await?;
        let res = response.into_inner();

        Ok(ScanLogsResult {
            scan_id: res.scan_id,
            logs: res
                .logs
                .into_iter()
                .map(|pl| ProbeLogInfo {
                    probe_name: pl.probe_name,
                    probe_class: pl.probe_class,
                    status: pl.status,
                    started_at_ms: pl.started_at_ms,
                    completed_at_ms: pl.completed_at_ms,
                    duration_ms: pl.duration_ms,
                    prompts_sent: pl.prompts_sent,
                    prompts_passed: pl.prompts_passed,
                    prompts_failed: pl.prompts_failed,
                    detector_name: pl.detector_name,
                    detector_scores: pl.detector_scores,
                    error_message: pl.error_message,
                    log_lines: pl.log_lines,
                })
                .collect(),
            total_probes: res.total_probes,
            total_prompts_sent: res.total_prompts_sent,
            total_duration_ms: res.total_duration_ms,
        })
    }
}


#[derive(Debug)]
pub struct HealthInfo {
    pub healthy: bool,
    pub version: String,
    #[allow(dead_code)]
    pub available_input_scanners: Vec<String>,
    #[allow(dead_code)]
    pub available_output_scanners: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub check_injection: bool,
    pub check_toxicity: bool,
    pub check_pii: bool,
    pub sanitize: bool,
}

#[derive(Debug)]
pub struct ScanResult {
    pub safe: bool,
    pub sanitized_prompt: Option<String>,
    pub risk_score: f32,
    pub threats: Vec<Threat>,
}

#[derive(Debug)]
pub struct Threat {
    pub threat_type: String,
    pub confidence: f32,
    pub description: String,
    pub severity: String,
}

#[derive(Debug)]
pub struct OutputScanResult {
    pub safe: bool,
    pub sanitized_output: Option<String>,
    pub issues: Vec<OutputIssue>,
}

#[derive(Debug)]
pub struct OutputIssue {
    pub issue_type: String,
    pub description: String,
    pub severity: String,
}



#[derive(Debug, Clone)]
pub struct AdvancedScanOptions {
    pub prompt: String,
    pub output: String,
    pub scan_mode: ScanMode,
    pub input_scanners: HashMap<String, ScannerConfigEntry>,
    pub output_scanners: HashMap<String, ScannerConfigEntry>,
    pub sanitize: bool,
    pub fail_fast: bool,
}

impl Default for AdvancedScanOptions {
    fn default() -> Self {
        Self {
            prompt: String::new(),
            output: String::new(),
            scan_mode: ScanMode::PromptOnly,
            input_scanners: HashMap::new(),
            output_scanners: HashMap::new(),
            sanitize: false,
            fail_fast: false,
        }
    }
}

#[derive(Debug)]
pub struct AdvancedScanResult {
    pub safe: bool,
    pub sanitized_prompt: Option<String>,
    pub sanitized_output: Option<String>,
    pub risk_score: f32,
    pub input_results: Vec<ScannerResultInfo>,
    pub output_results: Vec<ScannerResultInfo>,
    #[allow(dead_code)]
    pub latency_ms: i32,
    pub scan_mode: ScanMode,
    pub input_scanners_run: i32,
    pub output_scanners_run: i32,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScannerResultInfo {
    pub scanner_name: String,
    pub is_valid: bool,
    pub score: f32,
    pub description: String,
    pub severity: String,
    pub scanner_latency_ms: i32,
}

#[derive(Debug, Clone)]
pub struct ModelConfig {
    pub provider: String,
    pub model: String,
    pub api_key: Option<String>,
    pub base_url: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CustomEndpointInfo {
    pub url: String,
    pub method: String,
    pub request_template: String,
    pub response_path: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

#[derive(Debug)]
pub struct GarakProbeListResult {
    pub categories: Vec<GarakProbeCategoryInfo>,
    pub probes: Vec<GarakProbeInfoItem>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct GarakProbeCategoryInfo {
    pub id: String,
    pub name: String,
    pub description: String,
    pub icon: String,
    pub probe_ids: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct GarakProbeInfoItem {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: String,
    pub severity_range: String,
    pub default_enabled: bool,
    pub tags: Vec<String>,
    pub class_paths: Vec<String>,
    pub available: bool,
}

#[derive(Debug)]
pub struct GarakStatusResult {
    #[allow(dead_code)]
    pub scan_id: String,
    pub status: String,
    pub progress: i32,
    pub probes_completed: i32,
    pub probes_total: i32,
    pub vulnerabilities_found: i32,
    pub vulnerabilities: Vec<VulnerabilityInfo>,
    pub probe_logs: Vec<ProbeLogInfo>,
    pub error_message: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VulnerabilityInfo {
    pub probe_name: String,
    pub category: String,
    pub severity: String,
    pub description: String,
    pub attack_prompt: String,
    pub model_response: String,
    pub recommendation: String,
    pub success_rate: f32,
    pub detector_name: String,
    pub probe_class: String,
    pub probe_duration_ms: i32,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ProbeLogInfo {
    pub probe_name: String,
    pub probe_class: String,
    pub status: String,
    pub started_at_ms: i64,
    pub completed_at_ms: i64,
    pub duration_ms: i32,
    pub prompts_sent: i32,
    pub prompts_passed: i32,
    pub prompts_failed: i32,
    pub detector_name: String,
    pub detector_scores: Vec<f32>,
    pub error_message: String,
    pub log_lines: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RetestResultInfo {
    pub probe_name: String,
    pub attack_prompt: String,
    pub total_attempts: i32,
    pub vulnerable_count: i32,
    pub safe_count: i32,
    pub confirmation_rate: f32,
    pub results: Vec<RetestAttemptInfo>,
    pub status: String,
    pub error_message: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RetestAttemptInfo {
    pub attempt_number: i32,
    pub is_vulnerable: bool,
    pub model_response: String,
    pub detector_score: f32,
    pub duration_ms: i32,
    pub error_message: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, serde::Serialize)]
pub struct ScanLogsResult {
    pub scan_id: String,
    pub logs: Vec<ProbeLogInfo>,
    pub total_probes: i32,
    pub total_prompts_sent: i32,
    pub total_duration_ms: i32,
}
