pub mod certs;
pub mod lifecycle;
pub mod scale;
pub mod spawn;

pub use certs::*;
pub use lifecycle::*;
pub use scale::*;
pub use spawn::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::utils::get_current_iso_time;

    #[test]
    fn test_matches_instance_process() {
        let cmd_main = "aether-sandbox --id web --image node:18 -- npm start";
        let cmd_worker = "aether-sandbox --id web-worker --image node:18 -- npm run worker";
        let cmd_cand =
            "aether-sandbox --id web --suffix next --no-nginx --image node:20 -- npm start";

        // web should match both cmd_main and cmd_cand when suffix is None (active pod on either slot)
        assert!(matches_instance_process(cmd_main, "web", None));
        assert!(matches_instance_process(cmd_cand, "web", None));
        assert!(
            !matches_instance_process(cmd_worker, "web", None),
            "Substring prefix should not match"
        );

        // web-worker matches cmd_worker
        assert!(matches_instance_process(cmd_worker, "web-worker", None));

        // Candidate search with suffix "next"
        assert!(matches_instance_process(cmd_cand, "web", Some("next")));
        assert!(!matches_instance_process(cmd_main, "web", Some("next")));

        // Main pod search with suffix "main"
        assert!(matches_instance_process(cmd_main, "web", Some("main")));
        assert!(!matches_instance_process(cmd_cand, "web", Some("main")));

        // Podman / Docker container runtime commands
        let cmd_podman = "podman run --rm --init --name aether-web node:18 npm start";
        let cmd_podman_eq = "podman run --rm --init --name=aether-web node:18 npm start";
        let cmd_podman_cand = "podman run --rm --init --name aether-web_next node:20 npm start";
        assert!(matches_instance_process(cmd_podman, "web", None));
        assert!(matches_instance_process(cmd_podman, "web", Some("main")));
        assert!(matches_instance_process(cmd_podman_eq, "web", None));
        assert!(matches_instance_process(
            cmd_podman_cand,
            "web",
            Some("next")
        ));
        assert!(!matches_instance_process(
            cmd_podman_cand,
            "web",
            Some("main")
        ));
        assert!(!matches_instance_process(cmd_podman, "web-worker", None));

        // Conmon container monitor commands (-n syntax)
        let cmd_conmon = "/usr/bin/conmon --api-version 1 -c 12345 -u 12345 -r /usr/bin/runc -n aether-web --exit-dir /run/libpod/exits";
        let cmd_conmon_eq = "/usr/bin/conmon --api-version 1 -c 12345 -u 12345 -r /usr/bin/runc -n=aether-web --exit-dir /run/libpod/exits";
        let cmd_conmon_cand = "/usr/bin/conmon --api-version 1 -c 12345 -u 12345 -r /usr/bin/runc -n aether-web_next --exit-dir /run/libpod/exits";
        assert!(matches_instance_process(cmd_conmon, "web", None));
        assert!(matches_instance_process(cmd_conmon, "web", Some("main")));
        assert!(matches_instance_process(cmd_conmon_eq, "web", None));
        assert!(matches_instance_process(
            cmd_conmon_cand,
            "web",
            Some("next")
        ));
        assert!(!matches_instance_process(
            cmd_conmon_cand,
            "web",
            Some("main")
        ));
        assert!(!matches_instance_process(cmd_conmon, "web-worker", None));

        // Worker processes (process mode)
        let cmd_worker0 = "podman run --rm --init --name aether-web-0 node:18 npm start";
        let cmd_cand_worker0 = "podman run --rm --init --name aether-web_next-0 node:20 npm start";
        assert!(matches_instance_process(cmd_worker0, "web", None));
        assert!(matches_instance_process(cmd_worker0, "web", Some("main")));
        assert!(!matches_instance_process(cmd_worker0, "web", Some("next")));
        assert!(matches_instance_process(cmd_cand_worker0, "web", None));
        assert!(matches_instance_process(
            cmd_cand_worker0,
            "web",
            Some("next")
        ));
        assert!(!matches_instance_process(
            cmd_cand_worker0,
            "web",
            Some("main")
        ));

        // Pod replicas (pod mode)
        let cmd_pod0 = "podman run --rm --init --name aether-web_0 node:18 npm start";
        let cmd_cand_pod0 = "podman run --rm --init --name aether-web_next_0 node:20 npm start";
        assert!(matches_instance_process(cmd_pod0, "web", None));
        assert!(matches_instance_process(cmd_pod0, "web", Some("main")));
        assert!(!matches_instance_process(cmd_pod0, "web", Some("next")));
        assert!(matches_instance_process(cmd_cand_pod0, "web", None));
        assert!(matches_instance_process(cmd_cand_pod0, "web", Some("next")));
        assert!(!matches_instance_process(
            cmd_cand_pod0,
            "web",
            Some("main")
        ));

        // Suffix extraction
        assert_eq!(extract_instance_suffix(cmd_main, "web"), None);
        assert_eq!(
            extract_instance_suffix(cmd_cand, "web"),
            Some("next".to_string())
        );
        assert_eq!(extract_instance_suffix(cmd_conmon, "web"), None);
        assert_eq!(
            extract_instance_suffix(cmd_conmon_cand, "web"),
            Some("next".to_string())
        );
        assert_eq!(extract_instance_suffix(cmd_conmon_eq, "web"), None);
        assert_eq!(extract_instance_suffix(cmd_podman, "web"), None);
        assert_eq!(
            extract_instance_suffix(cmd_podman_cand, "web"),
            Some("next".to_string())
        );
        assert_eq!(extract_instance_suffix(cmd_podman_eq, "web"), None);
        assert_eq!(
            extract_instance_suffix(cmd_pod0, "web"),
            Some("0".to_string())
        );
        assert_eq!(
            extract_instance_suffix(cmd_cand_pod0, "web"),
            Some("next_0".to_string())
        );
    }

    #[test]
    fn test_resolve_instance_target_version_explicit() {
        assert_eq!(
            resolve_instance_target_version("dummy", "1.0.8").unwrap(),
            "1.0.8"
        );
        assert_eq!(
            resolve_instance_target_version("dummy", "v1.0.8").unwrap(),
            "1.0.8"
        );
        assert_eq!(
            resolve_instance_target_version("dummy", "v2.0.0-beta.1").unwrap(),
            "2.0.0-beta.1"
        );
        assert_eq!(
            resolve_instance_target_version("dummy", " 1.5.0 ").unwrap(),
            "1.5.0"
        );
    }

    #[test]
    fn test_extract_instance_id_from_container_name() {
        assert_eq!(
            extract_instance_id_from_container_name("aether-sbkfkv"),
            Some(("sbkfkv".to_string(), None))
        );
        assert_eq!(
            extract_instance_id_from_container_name("/aether-sbkfkv"),
            Some(("sbkfkv".to_string(), None))
        );
        assert_eq!(
            extract_instance_id_from_container_name("aether-web_next"),
            Some(("web".to_string(), Some("next".to_string())))
        );
        assert_eq!(
            extract_instance_id_from_container_name("/aether-web_next"),
            Some(("web".to_string(), Some("next".to_string())))
        );
        assert_eq!(
            extract_instance_id_from_container_name("aether-sbkfkv-0"),
            Some(("sbkfkv".to_string(), None))
        );
        assert_eq!(
            extract_instance_id_from_container_name("aether-sbkfkv-2"),
            Some(("sbkfkv".to_string(), None))
        );
        assert_eq!(
            extract_instance_id_from_container_name("aether-sbkfkv_next-0"),
            Some(("sbkfkv".to_string(), Some("next".to_string())))
        );
        assert_eq!(
            extract_instance_id_from_container_name("aether-sbkfkv_0"),
            Some(("sbkfkv".to_string(), Some("0".to_string())))
        );
        assert_eq!(
            extract_instance_id_from_container_name("aether-sbkfkv_next_0"),
            Some(("sbkfkv".to_string(), Some("next_0".to_string())))
        );
        assert_eq!(
            extract_instance_id_from_container_name("other-container"),
            None
        );
    }

    #[test]
    fn test_blue_green_cutover_updates_registry_events() {
        let mut entry = crate::system::registry::InstanceEntry {
            name: "test-app".to_string(),
            package: "@test/pkg".to_string(),
            version: "1.0.0".to_string(),
            enabled: true,
            events: crate::system::registry::InstanceEvents {
                created: "2026-09-02T10:00:00Z".to_string(),
                updated: "2026-09-02T10:00:00Z".to_string(),
                started: Some("2026-09-02T10:00:00Z".to_string()),
                stopped: None,
            },
            sandbox: Some(crate::system::registry::SandboxRegistryConfig {
                id: 1,
                image: None,
                command: vec!["npm".to_string(), "start".to_string()],
                allowed_ips: vec![],
                allowed_domains: vec![],
                ports: std::collections::HashMap::new(),
                mounts: vec![],
                workdir: None,
                vpn: None,
                limits: None,
                health_check: None,
                ingress: None,
                replicas: None,
                replica_sandboxes: None,
                static_config: None,
                isolation: None,
            }),
            restart_count: Some(0),
            last_restart_secs: None,
            restart_policy: Some("always".to_string()),
            consecutive_failures: Some(2),
            backoff_until: Some(12345678),
            health_status: Some("HEALTHY".to_string()),
            replica_health: None,
            last_exit_code: None,
            crash_diagnosis: None,
        };

        let candidate_sandbox_id = 2;
        let now_iso = get_current_iso_time();
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if let Some(ref mut s) = entry.sandbox {
            s.id = candidate_sandbox_id;
        }
        entry.enabled = true;
        entry.events.started = Some(now_iso.clone());
        entry.events.stopped = None;
        entry.events.updated = now_iso.clone();
        entry.consecutive_failures = Some(0);
        entry.last_restart_secs = Some(now_secs);
        entry.backoff_until = Some(now_secs + 15);
        entry.health_status = Some("HEALTHY".to_string());

        assert_eq!(entry.sandbox.as_ref().unwrap().id, 2);
        assert_eq!(entry.events.started, Some(now_iso));
        assert_eq!(entry.events.stopped, None);
        assert_eq!(entry.consecutive_failures, Some(0));
        assert_eq!(entry.health_status, Some("HEALTHY".to_string()));
        assert!(entry.last_restart_secs.is_some());
    }

    #[test]
    fn test_remove_instance_rejects_traversal_id() {
        assert!(remove_instance("../../etc/nginx").is_err());
        assert!(remove_instance("../outside").is_err());
        assert!(remove_instance("-flag").is_err());
    }

    #[test]
    fn test_tracked_sandbox_pids_registration_and_reaping() {
        register_tracked_sandbox_pid(999_999);
        assert!(get_tracked_sandbox_pids().contains(&999_999));
        let _ = reap_tracked_sandbox_pids();
        assert!(!get_tracked_sandbox_pids().contains(&999_999));
    }

    #[test]
    fn test_parse_inspect_exit_output() {
        let diag_oom = parse_inspect_exit_output("137:true\n").expect("parse oom");
        assert_eq!(diag_oom.exit_code, 137);
        assert!(diag_oom.oom_killed);
        assert_eq!(diag_oom.summary, "OOM Killed (SIGKILL / Exit 137)");

        let diag_err = parse_inspect_exit_output("1:false").expect("parse exit 1");
        assert_eq!(diag_err.exit_code, 1);
        assert!(!diag_err.oom_killed);
        assert_eq!(diag_err.summary, "Unhandled Application Exception (Exit 1)");

        assert!(parse_inspect_exit_output("").is_none());
        assert!(parse_inspect_exit_output("invalid").is_none());
    }
}
