use crate::client::DaemonClient;
use aether_common::system::{
    PodLimits, SecretInjectionSpec, TaskCreateRequest, TaskExecRequest, TaskRunRequest,
};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};
use webergency_stack_core::codec::{ConfigValue, FromJson, ToJson};
use webergency_stack_core::json;

fn json_rpc_result(id: ConfigValue, result: ConfigValue) -> String {
    webergency_stack_core::codec::json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    }))
}

fn json_rpc_error(id: ConfigValue, code: i64, message: &str) -> String {
    webergency_stack_core::codec::json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    }))
}

fn tool_text_result(text: String, is_error: bool) -> ConfigValue {
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": is_error
    })
}

fn extract_str_vec(args: &ConfigValue, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn extract_str_map(args: &ConfigValue, key: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some(obj) = args.get(key).and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                map.insert(k.clone(), s.to_string());
            }
        }
    }
    map
}

fn extract_u16_vec(args: &ConfigValue, key: &str) -> Vec<u16> {
    args.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_u64().and_then(|n| u16::try_from(n).ok()))
                .filter(|p| *p > 0)
                .collect()
        })
        .unwrap_or_default()
}

fn extract_secret_injections(args: &ConfigValue, key: &str) -> Vec<SecretInjectionSpec> {
    args.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| SecretInjectionSpec::from_json(item).ok())
                .filter(|spec| !spec.env_var.trim().is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub fn mcp_tools_list() -> ConfigValue {
    json!({
        "tools": [
            {
                "name": "sandbox_templates",
                "description": "List available named sandbox templates (e.g. minimal, python, node, browser), their images, resource defaults, and supported capability tags.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "sandbox_run",
                "description": "Run a one-shot ephemeral sandbox command (offline by default) and immediately discard the container and workspace. Specify 'template', 'capabilities', or 'image'.",
                "inputSchema": {
                    "type": "object",
                    "required": ["command"],
                    "properties": {
                        "id": { "type": "string", "description": "Optional caller-assigned task identifier" },
                        "image": { "type": "string", "description": "Explicit OCI container image (overrides template/capabilities)" },
                        "template": { "type": "string", "description": "Named template (e.g. minimal, python, node, browser)" },
                        "capabilities": { "type": "array", "items": { "type": "string" }, "description": "Required capabilities (auto-selects lightest matching template)" },
                        "command": { "type": "array", "items": { "type": "string" }, "description": "Command argv to run" },
                        "workdir": { "type": "string" },
                        "env": { "type": "object", "additionalProperties": { "type": "string" } },
                        "mounts": { "type": "array", "items": { "type": "string" }, "description": "Host bind mounts (host:container[:opts]); restricted by policy for non-root tenants" },
                        "files": { "type": "object", "additionalProperties": { "type": "string" } },
                        "collectFiles": { "type": "array", "items": { "type": "string" } },
                        "allowedDomains": { "type": "array", "items": { "type": "string" } },
                        "allowedIPs": { "type": "array", "items": { "type": "string" } },
                        "isolation": { "type": "string", "enum": ["oci", "gvisor", "krun"] },
                        "stdin": { "type": "string" },
                        "timeoutSeconds": { "type": "integer" },
                        "pidsLimit": { "type": "integer", "description": "Maximum number of PIDs allowed inside the sandbox" },
                        "maxOutputBytes": { "type": "integer", "description": "Maximum captured stdout/stderr bytes per stream" },
                        "readOnlyRootfs": { "type": "boolean" },
                        "user": { "type": "string", "description": "Container user/group (e.g. 1000:1000)" },
                        "exposePorts": { "type": "array", "items": { "type": "integer" }, "description": "Container ports to expose for preview forwarding" },
                        "secretInjections": {
                            "type": "array",
                            "description": "Zero-secret proxy injection rules; real secrets never enter container env vars",
                            "items": {
                                "type": "object",
                                "required": ["envVar", "secretValue", "allowedHosts"],
                                "properties": {
                                    "envVar": { "type": "string" },
                                    "secretValue": { "type": "string" },
                                    "allowedHosts": { "type": "array", "items": { "type": "string" } },
                                    "headerName": { "type": "string" },
                                    "headerPrefix": { "type": "string" },
                                    "baseUrlEnvVar": { "type": "string" }
                                }
                            }
                        },
                        "cpu": { "type": "number" },
                        "memory": { "type": "string" }
                    }
                }
            },
            {
                "name": "sandbox_create",
                "description": "Create a task-bound multi-step ephemeral sandbox session that persists /workspace across exec calls until destroyed or TTL expires. Specify 'template', 'capabilities', or 'image'.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "description": "Optional caller-assigned task session ID" },
                        "image": { "type": "string" },
                        "template": { "type": "string" },
                        "capabilities": { "type": "array", "items": { "type": "string" } },
                        "workdir": { "type": "string" },
                        "env": { "type": "object", "additionalProperties": { "type": "string" } },
                        "mounts": { "type": "array", "items": { "type": "string" }, "description": "Host bind mounts (host:container[:opts]); restricted by policy for non-root tenants" },
                        "files": { "type": "object", "additionalProperties": { "type": "string" } },
                        "allowedDomains": { "type": "array", "items": { "type": "string" } },
                        "allowedIPs": { "type": "array", "items": { "type": "string" } },
                        "isolation": { "type": "string", "enum": ["oci", "gvisor", "krun"] },
                        "ttlSeconds": { "type": "integer" },
                        "idleTimeoutSeconds": { "type": "integer" },
                        "pidsLimit": { "type": "integer", "description": "Maximum number of PIDs allowed inside the sandbox" },
                        "readOnlyRootfs": { "type": "boolean" },
                        "user": { "type": "string", "description": "Container user/group (e.g. 1000:1000)" },
                        "exposePorts": { "type": "array", "items": { "type": "integer" }, "description": "Container ports to expose for preview forwarding" },
                        "secretInjections": {
                            "type": "array",
                            "description": "Zero-secret proxy injection rules; real secrets never enter container env vars",
                            "items": {
                                "type": "object",
                                "required": ["envVar", "secretValue", "allowedHosts"],
                                "properties": {
                                    "envVar": { "type": "string" },
                                    "secretValue": { "type": "string" },
                                    "allowedHosts": { "type": "array", "items": { "type": "string" } },
                                    "headerName": { "type": "string" },
                                    "headerPrefix": { "type": "string" },
                                    "baseUrlEnvVar": { "type": "string" }
                                }
                            }
                        },
                        "cpu": { "type": "number" },
                        "memory": { "type": "string" }
                    }
                }
            },
            {
                "name": "sandbox_exec",
                "description": "Execute a command inside an existing task-bound sandbox session.",
                "inputSchema": {
                    "type": "object",
                    "required": ["taskId", "command"],
                    "properties": {
                        "taskId": { "type": "string" },
                        "command": { "type": "array", "items": { "type": "string" } },
                        "workdir": { "type": "string" },
                        "env": { "type": "object", "additionalProperties": { "type": "string" } },
                        "files": { "type": "object", "additionalProperties": { "type": "string" } },
                        "collectFiles": { "type": "array", "items": { "type": "string" } },
                        "stdin": { "type": "string" },
                        "timeoutSeconds": { "type": "integer" },
                        "maxOutputBytes": { "type": "integer", "description": "Maximum captured stdout/stderr bytes per stream" }
                    }
                }
            },
            {
                "name": "sandbox_write_files",
                "description": "Write one or more UTF-8 text files into a task session's /workspace.",
                "inputSchema": {
                    "type": "object",
                    "required": ["taskId", "files"],
                    "properties": {
                        "taskId": { "type": "string" },
                        "files": { "type": "object", "additionalProperties": { "type": "string" } }
                    }
                }
            },
            {
                "name": "sandbox_read_file",
                "description": "Read a text file from a task session's /workspace.",
                "inputSchema": {
                    "type": "object",
                    "required": ["taskId", "path"],
                    "properties": {
                        "taskId": { "type": "string" },
                        "path": { "type": "string" }
                    }
                }
            },
            {
                "name": "sandbox_list_files",
                "description": "List relative file paths inside a task session's /workspace.",
                "inputSchema": {
                    "type": "object",
                    "required": ["taskId"],
                    "properties": {
                        "taskId": { "type": "string" }
                    }
                }
            },
            {
                "name": "sandbox_list",
                "description": "List active task-bound ephemeral sandbox sessions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "sandbox_destroy",
                "description": "Immediately stop and discard a task-bound sandbox session, its network namespace, and its /workspace.",
                "inputSchema": {
                    "type": "object",
                    "required": ["taskId"],
                    "properties": {
                        "taskId": { "type": "string" }
                    }
                }
            },
            {
                "name": "sandbox_fork",
                "description": "Fork an active task session's /workspace into a new sibling task session for parallel agent branching.",
                "inputSchema": {
                    "type": "object",
                    "required": ["taskId"],
                    "properties": {
                        "taskId": { "type": "string" },
                        "id": { "type": "string" },
                        "ttlSeconds": { "type": "integer" },
                        "idleTimeoutSeconds": { "type": "integer" },
                        "isolation": { "type": "string", "enum": ["oci", "gvisor", "krun"] }
                    }
                }
            },
            {
                "name": "sandbox_preview",
                "description": "Create an ephemeral signed preview URL forwarding to a port inside an active task session.",
                "inputSchema": {
                    "type": "object",
                    "required": ["taskId"],
                    "properties": {
                        "taskId": { "type": "string" },
                        "port": { "type": "integer" },
                        "ttlSeconds": { "type": "integer" }
                    }
                }
            },
            {
                "name": "job_submit",
                "description": "Submit an asynchronous background sandbox job with optional retries, priority, idempotency key, and completion webhook.",
                "inputSchema": {
                    "type": "object",
                    "required": ["command"],
                    "properties": {
                        "image": { "type": "string" },
                        "template": { "type": "string" },
                        "capabilities": { "type": "array", "items": { "type": "string" } },
                        "command": { "type": "array", "items": { "type": "string" } },
                        "maxRetries": { "type": "integer" },
                        "priority": { "type": "integer" },
                        "idempotencyKey": { "type": "string" },
                        "webhookUrl": { "type": "string" },
                        "timeoutSeconds": { "type": "integer" }
                    }
                }
            },
            {
                "name": "job_status",
                "description": "Get status, exit diagnosis, attempts, and result of an async background job.",
                "inputSchema": {
                    "type": "object",
                    "required": ["jobId"],
                    "properties": {
                        "jobId": { "type": "string" }
                    }
                }
            },
            {
                "name": "job_cancel",
                "description": "Cancel a queued, retrying, or running async background job.",
                "inputSchema": {
                    "type": "object",
                    "required": ["jobId"],
                    "properties": {
                        "jobId": { "type": "string" }
                    }
                }
            },
            {
                "name": "schedule_create",
                "description": "Create a recurring UTC cron schedule that runs an ephemeral sandbox template/command.",
                "inputSchema": {
                    "type": "object",
                    "required": ["cron", "command"],
                    "properties": {
                        "name": { "type": "string" },
                        "cron": { "type": "string", "description": "5-field UTC cron expression or @hourly/@daily/@weekly/@every_5m" },
                        "template": { "type": "string" },
                        "image": { "type": "string" },
                        "command": { "type": "array", "items": { "type": "string" } },
                        "overlapPolicy": { "type": "string", "enum": ["skip", "queue", "cancel_previous"] },
                        "maxRetries": { "type": "integer" }
                    }
                }
            },
            {
                "name": "schedule_list",
                "description": "List recurring sandbox cron schedules visible to the caller.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "usage_summary",
                "description": "Retrieve tenant-scoped sandbox/job metering totals (CPU-ms, memory-MB-seconds, runs) and live quota utilization.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tenant": { "type": "string" }
                    }
                }
            }
        ]
    })
}

fn dispatch_tool_call(name: &str, args: &ConfigValue, client: &DaemonClient) -> ConfigValue {
    match name {
        "sandbox_templates" => match client.list_task_templates() {
            Ok(templates) => tool_text_result(
                webergency_stack_core::codec::json::to_string_pretty(&templates.to_json()),
                false,
            ),
            Err(e) => tool_text_result(e, true),
        },
        "sandbox_run" => {
            let cpu = args.get("cpu").and_then(|v| v.as_f64());
            let memory = args.get("memory").and_then(|v| v.as_str()).map(ToString::to_string);
            let req = TaskRunRequest {
                id: args.get("id").and_then(|v| v.as_str()).map(ToString::to_string),
                image: args.get("image").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                template: args.get("template").and_then(|v| v.as_str()).map(ToString::to_string),
                capabilities: extract_str_vec(args, "capabilities"),
                command: extract_str_vec(args, "command"),
                workdir: args.get("workdir").and_then(|v| v.as_str()).map(ToString::to_string),
                env: extract_str_map(args, "env"),
                mounts: extract_str_vec(args, "mounts"),
                files: extract_str_map(args, "files"),
                collect_files: extract_str_vec(args, "collectFiles"),
                allowed_domains: extract_str_vec(args, "allowedDomains"),
                allowed_ips: extract_str_vec(args, "allowedIPs"),
                limits: if cpu.is_some() || memory.is_some() {
                    Some(PodLimits { cpu, memory })
                } else {
                    None
                },
                pids_limit: args.get("pidsLimit").and_then(|v| v.as_u64()).map(|n| n as u32),
                timeout_seconds: args.get("timeoutSeconds").and_then(|v| v.as_u64()),
                max_output_bytes: args.get("maxOutputBytes").and_then(|v| v.as_u64()).map(|n| n as usize),
                read_only_rootfs: args.get("readOnlyRootfs").and_then(|v| v.as_bool()),
                isolation: args.get("isolation").and_then(|v| v.as_str()).map(ToString::to_string),
                stdin: args.get("stdin").and_then(|v| v.as_str()).map(ToString::to_string),
                tenant_id: None,
                user: args.get("user").and_then(|v| v.as_str()).map(ToString::to_string),
                expose_ports: extract_u16_vec(args, "exposePorts"),
                secret_injections: extract_secret_injections(args, "secretInjections"),
            };
            match client.run_task(&req) {
                Ok(res) => tool_text_result(
                    webergency_stack_core::codec::json::to_string_pretty(&res.to_json()),
                    !res.success,
                ),
                Err(e) => tool_text_result(e, true),
            }
        }
        "sandbox_create" => {
            let cpu = args.get("cpu").and_then(|v| v.as_f64());
            let memory = args.get("memory").and_then(|v| v.as_str()).map(ToString::to_string);
            let req = TaskCreateRequest {
                id: args.get("id").and_then(|v| v.as_str()).map(ToString::to_string),
                image: args.get("image").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                template: args.get("template").and_then(|v| v.as_str()).map(ToString::to_string),
                capabilities: extract_str_vec(args, "capabilities"),
                workdir: args.get("workdir").and_then(|v| v.as_str()).map(ToString::to_string),
                env: extract_str_map(args, "env"),
                mounts: extract_str_vec(args, "mounts"),
                files: extract_str_map(args, "files"),
                allowed_domains: extract_str_vec(args, "allowedDomains"),
                allowed_ips: extract_str_vec(args, "allowedIPs"),
                limits: if cpu.is_some() || memory.is_some() {
                    Some(PodLimits { cpu, memory })
                } else {
                    None
                },
                pids_limit: args.get("pidsLimit").and_then(|v| v.as_u64()).map(|n| n as u32),
                read_only_rootfs: args.get("readOnlyRootfs").and_then(|v| v.as_bool()),
                isolation: args.get("isolation").and_then(|v| v.as_str()).map(ToString::to_string),
                ttl_seconds: args.get("ttlSeconds").and_then(|v| v.as_u64()),
                idle_timeout_seconds: args.get("idleTimeoutSeconds").and_then(|v| v.as_u64()),
                tenant_id: None,
                user: args.get("user").and_then(|v| v.as_str()).map(ToString::to_string),
                expose_ports: extract_u16_vec(args, "exposePorts"),
                secret_injections: extract_secret_injections(args, "secretInjections"),
            };
            match client.create_task(&req) {
                Ok(info) => tool_text_result(
                    webergency_stack_core::codec::json::to_string_pretty(&info.to_json()),
                    false,
                ),
                Err(e) => tool_text_result(e, true),
            }
        }
        "sandbox_exec" => {
            let task_id = args.get("taskId").and_then(|v| v.as_str()).unwrap_or("");
            let req = TaskExecRequest {
                command: extract_str_vec(args, "command"),
                workdir: args.get("workdir").and_then(|v| v.as_str()).map(ToString::to_string),
                env: extract_str_map(args, "env"),
                files: extract_str_map(args, "files"),
                collect_files: extract_str_vec(args, "collectFiles"),
                stdin: args.get("stdin").and_then(|v| v.as_str()).map(ToString::to_string),
                timeout_seconds: args.get("timeoutSeconds").and_then(|v| v.as_u64()),
                max_output_bytes: args.get("maxOutputBytes").and_then(|v| v.as_u64()).map(|n| n as usize),
            };
            match client.exec_task(task_id, &req) {
                Ok(res) => tool_text_result(
                    webergency_stack_core::codec::json::to_string_pretty(&res.to_json()),
                    !res.success,
                ),
                Err(e) => tool_text_result(e, true),
            }
        }
        "sandbox_write_files" => {
            let task_id = args.get("taskId").and_then(|v| v.as_str()).unwrap_or("");
            let files = extract_str_map(args, "files");
            match client.write_task_files(task_id, &files) {
                Ok(n) => tool_text_result(
                    webergency_stack_core::codec::json::to_string(&json!({
                        "success": true,
                        "taskId": task_id,
                        "written": n
                    })),
                    false,
                ),
                Err(e) => tool_text_result(e, true),
            }
        }
        "sandbox_read_file" => {
            let task_id = args.get("taskId").and_then(|v| v.as_str()).unwrap_or("");
            let path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            match client.read_task_file(task_id, path) {
                Ok(content) => tool_text_result(content, false),
                Err(e) => tool_text_result(e, true),
            }
        }
        "sandbox_list_files" => {
            let task_id = args.get("taskId").and_then(|v| v.as_str()).unwrap_or("");
            match client.list_task_files(task_id) {
                Ok(files) => tool_text_result(
                    webergency_stack_core::codec::json::to_string_pretty(&files.to_json()),
                    false,
                ),
                Err(e) => tool_text_result(e, true),
            }
        }
        "sandbox_list" => match client.list_tasks() {
            Ok(tasks) => tool_text_result(
                webergency_stack_core::codec::json::to_string_pretty(&tasks.to_json()),
                false,
            ),
            Err(e) => tool_text_result(e, true),
        },
        "sandbox_destroy" => {
            let task_id = args.get("taskId").and_then(|v| v.as_str()).unwrap_or("");
            match client.destroy_task(task_id) {
                Ok(()) => tool_text_result(
                    webergency_stack_core::codec::json::to_string(&json!({
                        "success": true,
                        "taskId": task_id
                    })),
                    false,
                ),
                Err(e) => tool_text_result(e, true),
            }
        }
        "sandbox_fork" => {
            let task_id = args.get("taskId").and_then(|v| v.as_str()).unwrap_or("");
            match client.fork_task_session(task_id, args) {
                Ok(v) => tool_text_result(
                    webergency_stack_core::codec::json::to_string_pretty(&v),
                    false,
                ),
                Err(e) => tool_text_result(e, true),
            }
        }
        "sandbox_preview" => {
            let task_id = args.get("taskId").and_then(|v| v.as_str()).unwrap_or("");
            let port = args.get("port").and_then(|v| v.as_u64()).unwrap_or(3000) as u16;
            let ttl = args.get("ttlSeconds").and_then(|v| v.as_u64()).unwrap_or(600);
            match client.create_task_preview(task_id, port, ttl) {
                Ok(v) => tool_text_result(
                    webergency_stack_core::codec::json::to_string_pretty(&v),
                    false,
                ),
                Err(e) => tool_text_result(e, true),
            }
        }
        "job_submit" => match client.submit_job(args) {
            Ok(v) => tool_text_result(
                webergency_stack_core::codec::json::to_string_pretty(&v),
                false,
            ),
            Err(e) => tool_text_result(e, true),
        },
        "job_status" => {
            let job_id = args.get("jobId").and_then(|v| v.as_str()).unwrap_or("");
            match client.get_job(job_id) {
                Ok(v) => tool_text_result(
                    webergency_stack_core::codec::json::to_string_pretty(&v),
                    false,
                ),
                Err(e) => tool_text_result(e, true),
            }
        }
        "job_cancel" => {
            let job_id = args.get("jobId").and_then(|v| v.as_str()).unwrap_or("");
            match client.cancel_job(job_id) {
                Ok(v) => tool_text_result(
                    webergency_stack_core::codec::json::to_string_pretty(&v),
                    false,
                ),
                Err(e) => tool_text_result(e, true),
            }
        }
        "schedule_create" => match client.create_schedule(args) {
            Ok(v) => tool_text_result(
                webergency_stack_core::codec::json::to_string_pretty(&v),
                false,
            ),
            Err(e) => tool_text_result(e, true),
        },
        "schedule_list" => match client.list_schedules() {
            Ok(v) => tool_text_result(
                webergency_stack_core::codec::json::to_string_pretty(&v),
                false,
            ),
            Err(e) => tool_text_result(e, true),
        },
        "usage_summary" => {
            let tenant = args.get("tenant").and_then(|v| v.as_str());
            match client.get_usage(tenant) {
                Ok(v) => tool_text_result(
                    webergency_stack_core::codec::json::to_string_pretty(&v),
                    false,
                ),
                Err(e) => tool_text_result(e, true),
            }
        }
        other => tool_text_result(format!("Unknown MCP tool '{}'", other), true),
    }
}

pub fn handle_mcp_request(raw: &str, client: &DaemonClient) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let val: ConfigValue = match webergency_stack_core::codec::json::from_str(trimmed) {
        Ok(v) => v,
        Err(e) => {
            return Some(json_rpc_error(
                ConfigValue::Null,
                -32700,
                &format!("Parse error: {}", e),
            ));
        }
    };
    let id = val.get("id").cloned();
    let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = val.get("params").cloned().unwrap_or(ConfigValue::Null);

    // JSON-RPC notifications have no `id` and MUST NOT receive a response
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap();

    match method {
        "initialize" => Some(json_rpc_result(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "aether",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "ping" => Some(json_rpc_result(id, json!({}))),
        "tools/list" => Some(json_rpc_result(id, mcp_tools_list())),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            Some(json_rpc_result(id, dispatch_tool_call(name, &args, client)))
        }
        other => Some(json_rpc_error(
            id,
            -32601,
            &format!("Method not found: {}", other),
        )),
    }
}

pub fn run_mcp_server(client: DaemonClient) {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else {
            break;
        };
        if let Some(resp) = handle_mcp_request(&line, &client) {
            if writeln!(stdout, "{}", resp).is_err() || stdout.flush().is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mcp_protocol_handshake_tools_list_and_errors() {
        let client = DaemonClient::with_base_url_and_token("http://127.0.0.1:9", None);

        let init = handle_mcp_request(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            &client,
        )
        .unwrap();
        let init_val: ConfigValue = webergency_stack_core::codec::json::from_str(&init).unwrap();
        assert_eq!(
            init_val.get("result").and_then(|r| r.get("protocolVersion")).and_then(|v| v.as_str()),
            Some("2024-11-05")
        );

        assert!(
            handle_mcp_request(
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                &client,
            )
            .is_none()
        );

        let ping = handle_mcp_request(
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            &client,
        )
        .unwrap();
        assert!(ping.contains("\"result\""));

        let list = handle_mcp_request(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            &client,
        )
        .unwrap();
        let list_val: ConfigValue = webergency_stack_core::codec::json::from_str(&list).unwrap();
        let tools = list_val
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .unwrap();
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
            .collect();
        for expected in [
            "sandbox_templates",
            "sandbox_run",
            "sandbox_create",
            "sandbox_exec",
            "sandbox_write_files",
            "sandbox_read_file",
            "sandbox_list_files",
            "sandbox_list",
            "sandbox_destroy",
            "sandbox_fork",
            "sandbox_preview",
            "job_submit",
            "job_status",
            "job_cancel",
            "schedule_create",
            "schedule_list",
            "usage_summary",
        ] {
            assert!(names.contains(&expected), "missing MCP tool {}", expected);
        }
        assert_eq!(names.len(), 17);

        let serialized_tools = webergency_stack_core::codec::json::to_string(&list_val);
        assert!(
            !serialized_tools.to_ascii_lowercase().contains("kata"),
            "MCP tool schemas must not reference removed 'kata' isolation"
        );
        for tool in tools {
            if let Some(iso_schema) = tool
                .get("inputSchema")
                .and_then(|s| s.get("properties"))
                .and_then(|p| p.get("isolation"))
            {
                let vals: Vec<&str> = iso_schema
                    .get("enum")
                    .and_then(|e| e.as_array())
                    .unwrap()
                    .iter()
                    .filter_map(|v| v.as_str())
                    .collect();
                assert_eq!(vals, vec!["oci", "gvisor", "krun"]);
            }
        }

        let unknown_tool = handle_mcp_request(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope","arguments":{}}}"#,
            &client,
        )
        .unwrap();
        let ut_val: ConfigValue =
            webergency_stack_core::codec::json::from_str(&unknown_tool).unwrap();
        assert_eq!(
            ut_val.get("result").and_then(|r| r.get("isError")).and_then(|v| v.as_bool()),
            Some(true)
        );

        let unknown_method = handle_mcp_request(
            r#"{"jsonrpc":"2.0","id":5,"method":"bogus/method"}"#,
            &client,
        )
        .unwrap();
        assert!(unknown_method.contains("-32601"));

        let parse_err = handle_mcp_request("{not-json", &client).unwrap();
        assert!(parse_err.contains("-32700"));
    }

    #[test]
    fn test_mcp_schema_documents_all_handler_fields_and_extractors() {
        let list_val = mcp_tools_list();
        let tools = list_val
            .get("tools")
            .and_then(|t| t.as_array())
            .unwrap();
        let find_props = |name: &str| {
            tools
                .iter()
                .find(|t| t.get("name").and_then(|n| n.as_str()) == Some(name))
                .and_then(|t| t.get("inputSchema"))
                .and_then(|s| s.get("properties"))
                .and_then(|p| p.as_object())
                .unwrap()
        };

        let run_props = find_props("sandbox_run");
        for field in [
            "id",
            "mounts",
            "pidsLimit",
            "maxOutputBytes",
            "user",
            "exposePorts",
            "secretInjections",
        ] {
            assert!(run_props.contains_key(field), "sandbox_run missing {}", field);
        }

        let create_props = find_props("sandbox_create");
        for field in [
            "id",
            "mounts",
            "pidsLimit",
            "user",
            "exposePorts",
            "secretInjections",
        ] {
            assert!(create_props.contains_key(field), "sandbox_create missing {}", field);
        }

        let exec_props = find_props("sandbox_exec");
        assert!(exec_props.contains_key("maxOutputBytes"), "sandbox_exec missing maxOutputBytes");

        let args = json!({
            "exposePorts": [3000, 0, 8080, 99999],
            "secretInjections": [
                {
                    "envVar": "API_KEY",
                    "secretValue": "sk-test",
                    "allowedHosts": ["api.example.com"],
                    "headerName": "Authorization",
                    "headerPrefix": "Bearer "
                }
            ]
        });
        assert_eq!(extract_u16_vec(&args, "exposePorts"), vec![3000, 8080]);
        let secrets = extract_secret_injections(&args, "secretInjections");
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].env_var, "API_KEY");
        assert_eq!(secrets[0].secret_value, "sk-test");
        assert_eq!(secrets[0].allowed_hosts, vec!["api.example.com"]);
        assert_eq!(secrets[0].header_name.as_deref(), Some("Authorization"));
    }
}
