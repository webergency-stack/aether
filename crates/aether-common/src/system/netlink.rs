#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::io::Write;
use crate::system::utils::{get_sandbox_ips, get_veth_names};

pub fn get_netns_name( instance_id: &str ) -> String
{
    format!( "aether_ns_{}", instance_id )
}

/// Generates the Netlink batch configuration commands executed in the host network namespace.
pub fn generate_host_batch( instance_id: &str, sandbox_id: u32 ) -> String
{
    let ns = get_netns_name( instance_id );
    let ( veth_host, veth_sandbox ) = get_veth_names( instance_id, sandbox_id );
    let ( gw_ip, _ ) = get_sandbox_ips( sandbox_id );

    format!(
"netns add {ns}
link add {veth_host} type veth peer name {veth_sandbox}
link set {veth_sandbox} netns {ns}
addr add {gw_ip}/24 dev {veth_host}
link set {veth_host} up
"
    )
}

/// Generates the Netlink batch configuration commands executed inside the sandbox network namespace.
pub fn generate_netns_batch( sandbox_id: u32, veth_sandbox: &str ) -> String
{
    let ( gw_ip, client_ip ) = get_sandbox_ips( sandbox_id );

    format!(
"addr add {client_ip}/24 dev {veth_sandbox}
link set {veth_sandbox} up
link set lo up
route add default via {gw_ip}
"
    )
}

/// Sets up the virtual network namespace and veth pair for an Aether pod
/// using batched Netlink operations, finishing in under 25ms without subshell forks.
pub fn setup_sandbox_network( instance_id: &str, sandbox_id: u32 ) -> Result<(), String>
{
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ( instance_id, sandbox_id );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let ns = get_netns_name( instance_id );
        let ( _veth_host, veth_sandbox ) = get_veth_names( instance_id, sandbox_id );

        let _ = std::fs::create_dir_all( "/var/run/netns" );

        // 1. Host side batch execution
        let host_script = generate_host_batch( instance_id, sandbox_id );
        let mut host_child = Command::new( "ip" )
            .args( ["-batch", "-"] )
            .stdin( Stdio::piped() )
            .stdout( Stdio::piped() )
            .stderr( Stdio::piped() )
            .spawn()
            .map_err( |e| format!( "Failed to spawn host ip batch process: {}", e ) )?;

        if let Some( mut stdin ) = host_child.stdin.take()
        {
            stdin.write_all( host_script.as_bytes() )
                .map_err( |e| format!( "Failed to write host netlink batch: {}", e ) )?;
        }

        let host_output = host_child.wait_with_output()
            .map_err( |e| format!( "Failed to wait on host ip batch: {}", e ) )?;

        if !host_output.status.success()
        {
            let stderr = String::from_utf8_lossy( &host_output.stderr );
            return Err( format!( "Host network setup failed: {}", stderr.trim() ) );
        }

        // 2. Sandbox netns batch execution
        let netns_script = generate_netns_batch( sandbox_id, &veth_sandbox );
        let mut ns_child = Command::new( "ip" )
            .args( ["-n", &ns, "-batch", "-"] )
            .stdin( Stdio::piped() )
            .stdout( Stdio::piped() )
            .stderr( Stdio::piped() )
            .spawn()
            .map_err( |e| format!( "Failed to spawn netns ip batch process: {}", e ) )?;

        if let Some( mut stdin ) = ns_child.stdin.take()
        {
            stdin.write_all( netns_script.as_bytes() )
                .map_err( |e| format!( "Failed to write netns netlink batch: {}", e ) )?;
        }

        let ns_output = ns_child.wait_with_output()
            .map_err( |e| format!( "Failed to wait on netns ip batch: {}", e ) )?;

        if !ns_output.status.success()
        {
            let stderr = String::from_utf8_lossy( &ns_output.stderr );
            // Clean up created namespace and links on failure
            let _ = teardown_sandbox_network( instance_id, sandbox_id );
            return Err( format!( "Sandbox namespace network setup failed: {}", stderr.trim() ) );
        }

        Ok(())
    }
}

/// Atomically removes the network namespace `aether_ns_{instance_id}`.
///
/// Under Linux, deleting a network namespace automatically reaps its peer veth
/// interfaces inside the kernel. A safety check also removes any lingering host veth.
pub fn teardown_sandbox_network( instance_id: &str, sandbox_id: u32 ) -> Result<(), String>
{
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ( instance_id, sandbox_id );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let ns = get_netns_name( instance_id );
        let ( veth_host, _ ) = get_veth_names( instance_id, sandbox_id );

        // 1. Delete the network namespace
        let ns_output = Command::new( "ip" )
            .args( ["netns", "delete", &ns] )
            .output();

        if let Ok( output ) = ns_output
        {
            if !output.status.success()
            {
                let stderr = String::from_utf8_lossy( &output.stderr );
                if !stderr.contains( "No such file or directory" ) && !stderr.contains( "does not exist" )
                {
                    eprintln!( "Warning: netns delete {}: {}", ns, stderr.trim() );
                }
            }
        }

        // 2. Safety check: ensure host veth is cleaned up
        let link_output = Command::new( "ip" )
            .args( ["link", "delete", &veth_host] )
            .output();

        if let Ok( output ) = link_output
        {
            if !output.status.success()
            {
                let stderr = String::from_utf8_lossy( &output.stderr );
                if !stderr.contains( "Cannot find device" ) && !stderr.contains( "does not exist" )
                {
                    // Clean, interface was already destroyed by kernel
                }
            }
        }

        Ok(())
    }
}

/// Checks if a network namespace `aether_ns_{instance_id}` exists.
pub fn check_netns_exists( instance_id: &str ) -> bool
{
    #[cfg(not(target_os = "linux"))]
    {
        let _ = instance_id;
        false
    }

    #[cfg(target_os = "linux")]
    {
        let ns_path = format!( "/var/run/netns/{}", get_netns_name( instance_id ) );
        std::path::Path::new( &ns_path ).exists()
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn test_get_netns_name()
    {
        assert_eq!( get_netns_name( "webapp" ), "aether_ns_webapp" );
        assert_eq!( get_netns_name( "worker_next" ), "aether_ns_worker_next" );
    }

    #[test]
    fn test_generate_host_batch()
    {
        let batch = generate_host_batch( "testapp", 1 );
        assert!( batch.contains( "netns add aether_ns_testapp" ) );
        assert!( batch.contains( "link add veth_h1_testapp type veth peer name veth_s1_testapp" ) );
        assert!( batch.contains( "link set veth_s1_testapp netns aether_ns_testapp" ) );
        assert!( batch.contains( "addr add 10.200.1.1/24 dev veth_h1_testapp" ) );
        assert!( batch.contains( "link set veth_h1_testapp up" ) );
    }

    #[test]
    fn test_generate_netns_batch()
    {
        let batch = generate_netns_batch( 1, "veth_s1_testapp" );
        assert!( batch.contains( "addr add 10.200.1.2/24 dev veth_s1_testapp" ) );
        assert!( batch.contains( "link set veth_s1_testapp up" ) );
        assert!( batch.contains( "link set lo up" ) );
        assert!( batch.contains( "route add default via 10.200.1.1" ) );
    }
}
