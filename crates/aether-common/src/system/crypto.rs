#![allow(unused_parens)]

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use webergency_stack_core::crypto::{
    aes_256_gcm_encrypt, aes_256_gcm_decrypt,
    hkdf_extract, hkdf_expand,
    pbkdf2_hmac_sha256,
    random_bytes,
    from_hex, to_hex,
};
pub use webergency_stack_core::config::{
    parse_env_str, serialize_env_str,
};

pub const MAGIC_HOST_HEADER: &[u8] = b"AETH_ENC_V1";
pub const MAGIC_PASS_HEADER: &[u8] = b"AETH_PASS_V1";
const INTERNAL_PEPPER: &[u8] = b"aether-internal-secret-pepper-2026-v1";
const NONCE_LEN: usize = 12;
const SALT_LEN: usize = 16;
const PBKDF2_ROUNDS: u32 = 100_000;

static CACHED_MACHINE_ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static CACHED_MASTER_KEY: std::sync::Mutex<Option<Vec<u8>>> = std::sync::Mutex::new( None );

pub fn get_master_key_path() -> PathBuf
{
    if let Ok( path ) = std::env::var( "AETHER_MASTER_KEY_PATH" )
    {
        return PathBuf::from( path );
    }

    let etc_dir = Path::new( "/etc/aether" );

    if( etc_dir.exists() || fs::create_dir_all( etc_dir ).is_ok() )
    {
        return etc_dir.join( "master.key" );
    }

    let inst_path = crate::system::get_instances_path();

    if let Some( parent ) = inst_path.parent()
    {
        if( parent.exists() || fs::create_dir_all( parent ).is_ok() )
        {
            return parent.join( "master.key" );
        }
    }

    let fallback_dir = std::env::temp_dir().join( "aether" );
    let _ = fs::create_dir_all( &fallback_dir );
    fallback_dir.join( "master.key" )
}

pub fn get_or_create_master_key() -> Result<Vec<u8>, String>
{
    if let Ok( key_hex ) = std::env::var( "AETHER_MASTER_KEY" )
    {
        if let Ok( bytes ) = from_hex( &key_hex )
        {
            if( bytes.len() == 32 )
            {
                return Ok( bytes );
            }
        }
    }

    let path = get_master_key_path();

    if( path.exists() )
    {
        let mut file = File::open( &path ).map_err( |e| format!( "Failed to open master key file: {}", e ) )?;
        let mut buffer = Vec::new();
        file.read_to_end( &mut buffer ).map_err( |e| format!( "Failed to read master key: {}", e ) )?;

        if( buffer.len() == 32 )
        {
            return Ok( buffer );
        }

        if let Ok( s ) = std::str::from_utf8( &buffer )
        {
            let trimmed = s.trim();

            if let Ok( bytes ) = from_hex( trimmed )
            {
                if( bytes.len() == 32 )
                {
                    return Ok( bytes );
                }
            }
        }
    }

    // Check cached fallback if disk write is not persistent
    if let Ok( guard ) = CACHED_MASTER_KEY.lock()
    {
        if let Some( ref k ) = *guard
        {
            return Ok( k.clone() );
        }
    }

    // Generate new 32-byte key via core random_bytes
    let key = random_bytes( 32 )?;

    if let Some( parent ) = path.parent()
    {
        let _ = fs::create_dir_all( parent );
    }

    let mut opts = OpenOptions::new();
    opts.write( true ).create( true ).truncate( true );

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode( 0o600 );
    }

    if let Ok( mut file ) = opts.open( &path )
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions( &path, fs::Permissions::from_mode( 0o600 ) );
        }

        let _ = file.write_all( &key );
    }

    if let Ok( mut guard ) = CACHED_MASTER_KEY.lock()
    {
        *guard = Some( key.clone() );
    }

    Ok( key )
}

pub fn get_machine_id() -> String
{
    CACHED_MACHINE_ID.get_or_init( || {
        if let Ok( id ) = std::env::var( "AETHER_MACHINE_ID" )
        {
            let trimmed = id.trim();

            if( !trimmed.is_empty() )
            {
                return trimmed.to_string();
            }
        }

        for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        {
            if let Ok( content ) = fs::read_to_string( path )
            {
                let trimmed = content.trim();

                if( !trimmed.is_empty() )
                {
                    return trimmed.to_string();
                }
            }
        }

        // Fallback persistent seed in /etc/aether/machine.id or local
        let id_path = get_master_key_path().with_file_name( "machine.id" );

        if let Ok( content ) = fs::read_to_string( &id_path )
        {
            let trimmed = content.trim();

            if( !trimmed.is_empty() )
            {
                return trimmed.to_string();
            }
        }

        let random_id = random_bytes( 16 ).unwrap_or_else( |_| vec![42u8; 16] );
        let hex_id = to_hex( &random_id );
        let _ = fs::write( &id_path, &hex_id );
        hex_id
    } ).clone()
}

pub fn derive_host_key( master_key: &[u8], machine_id: &str ) -> [u8; 32]
{
    let prk = hkdf_extract( machine_id.as_bytes(), master_key );
    let okm_vec = hkdf_expand( &prk, INTERNAL_PEPPER, 32 ).expect( "32 bytes is a valid HKDF length for Sha256" );
    let mut okm = [0u8; 32];
    okm.copy_from_slice( &okm_vec );
    okm
}

pub fn get_active_host_key() -> Result<[u8; 32], String>
{
    let master_key = get_or_create_master_key()?;
    let machine_id = get_machine_id();
    Ok( derive_host_key( &master_key, &machine_id ) )
}

pub fn encrypt_secrets( plaintext: &str, key: &[u8; 32] ) -> Result<Vec<u8>, String>
{
    let nonce_vec = random_bytes( NONCE_LEN )?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice( &nonce_vec );

    let ( mut ciphertext, tag ) = aes_256_gcm_encrypt( key, &nonce_bytes, b"", plaintext.as_bytes() );
    ciphertext.extend_from_slice( &tag );

    let mut result = Vec::with_capacity( MAGIC_HOST_HEADER.len() + NONCE_LEN + ciphertext.len() );
    result.extend_from_slice( MAGIC_HOST_HEADER );
    result.extend_from_slice( &nonce_bytes );
    result.extend_from_slice( &ciphertext );
    Ok( result )
}

pub fn decrypt_secrets( bytes: &[u8], key: &[u8; 32] ) -> Result<String, String>
{
    let min_len = MAGIC_HOST_HEADER.len() + NONCE_LEN + 16; // 16 bytes auth tag

    if( bytes.len() < min_len )
    {
        return Err( "Encrypted payload too short".to_string() );
    }

    if( &bytes[..MAGIC_HOST_HEADER.len()] != MAGIC_HOST_HEADER )
    {
        return Err( "Invalid or unrecognized encryption header".to_string() );
    }

    let nonce_start = MAGIC_HOST_HEADER.len();
    let nonce_end = nonce_start + NONCE_LEN;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice( &bytes[nonce_start..nonce_end] );

    let ct_and_tag = &bytes[nonce_end..];

    if( ct_and_tag.len() < 16 )
    {
        return Err( "Ciphertext too short for auth tag".to_string() );
    }

    let ct_len = ct_and_tag.len() - 16;
    let ciphertext = &ct_and_tag[..ct_len];
    let mut tag = [0u8; 16];
    tag.copy_from_slice( &ct_and_tag[ct_len..] );

    let decrypted = aes_256_gcm_decrypt( key, &nonce_bytes, b"", ciphertext, &tag )
        .map_err( |e| format!( "Decryption failed or invalid authentication tag: {}", e ) )?;

    String::from_utf8( decrypted ).map_err( |e| format!( "Decrypted data is not valid UTF-8: {}", e ) )
}

pub fn export_secrets_with_passphrase( plaintext: &str, passphrase: &str ) -> Result<Vec<u8>, String>
{
    if( passphrase.trim().is_empty() )
    {
        return Err( "Passphrase cannot be empty".to_string() );
    }

    let salt_vec = random_bytes( SALT_LEN )?;
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice( &salt_vec );

    let mut derived_key = [0u8; 32];
    pbkdf2_hmac_sha256( passphrase.as_bytes(), &salt, PBKDF2_ROUNDS, &mut derived_key );

    let nonce_vec = random_bytes( NONCE_LEN )?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice( &nonce_vec );

    let ( mut ciphertext, tag ) = aes_256_gcm_encrypt( &derived_key, &nonce_bytes, b"", plaintext.as_bytes() );
    ciphertext.extend_from_slice( &tag );

    let mut result = Vec::with_capacity( MAGIC_PASS_HEADER.len() + SALT_LEN + NONCE_LEN + ciphertext.len() );
    result.extend_from_slice( MAGIC_PASS_HEADER );
    result.extend_from_slice( &salt );
    result.extend_from_slice( &nonce_bytes );
    result.extend_from_slice( &ciphertext );
    Ok( result )
}

pub fn import_secrets_with_passphrase( bytes: &[u8], passphrase: &str ) -> Result<String, String>
{
    let min_len = MAGIC_PASS_HEADER.len() + SALT_LEN + NONCE_LEN + 16;

    if( bytes.len() < min_len )
    {
        return Err( "Encrypted archive secret too short".to_string() );
    }

    if( &bytes[..MAGIC_PASS_HEADER.len()] != MAGIC_PASS_HEADER )
    {
        return Err( "Invalid passphrase-encrypted header".to_string() );
    }

    let salt_start = MAGIC_PASS_HEADER.len();
    let salt_end = salt_start + SALT_LEN;
    let nonce_end = salt_end + NONCE_LEN;

    let salt = &bytes[salt_start..salt_end];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice( &bytes[salt_end..nonce_end] );

    let ct_and_tag = &bytes[nonce_end..];

    if( ct_and_tag.len() < 16 )
    {
        return Err( "Ciphertext too short for auth tag".to_string() );
    }

    let ct_len = ct_and_tag.len() - 16;
    let ciphertext = &ct_and_tag[..ct_len];
    let mut tag = [0u8; 16];
    tag.copy_from_slice( &ct_and_tag[ct_len..] );

    let mut derived_key = [0u8; 32];
    pbkdf2_hmac_sha256( passphrase.as_bytes(), salt, PBKDF2_ROUNDS, &mut derived_key );

    let decrypted = aes_256_gcm_decrypt( &derived_key, &nonce_bytes, b"", ciphertext, &tag )
        .map_err( |e| format!( "Failed to decrypt secret with passphrase (wrong passphrase or corrupted archive): {}", e ) )?;

    String::from_utf8( decrypted ).map_err( |e| format!( "Decrypted data is not valid UTF-8: {}", e ) )
}

pub fn load_env_from_dir( dir: &Path ) -> Result<HashMap<String, String>, String>
{
    let enc_path = dir.join( ".env.enc" );

    if( enc_path.exists() )
    {
        let bytes = fs::read( &enc_path ).map_err( |e| format!( "Failed to read .env.enc: {}", e ) )?;
        let key = get_active_host_key()?;
        let decrypted = decrypt_secrets( &bytes, &key )?;
        return Ok( parse_env_str( &decrypted ) );
    }

    Ok( HashMap::new() )
}

pub fn save_env_to_dir( dir: &Path, variables: &HashMap<String, String> ) -> Result<(), String>
{
    fs::create_dir_all( dir ).map_err( |e| format!( "Failed to create directory {:?}: {}", dir, e ) )?;
    let enc_path = dir.join( ".env.enc" );

    let plaintext = serialize_env_str( variables );
    let key = get_active_host_key()?;
    let encrypted = encrypt_secrets( &plaintext, &key )?;

    let nonce_bytes = random_bytes( 8 ).unwrap_or_else( |_| vec![1, 2, 3, 4, 5, 6, 7, 8] );
    let nonce = u64::from_ne_bytes( nonce_bytes.try_into().unwrap() );
    let tmp_path = dir.join( format!( ".env.enc.tmp.{}", nonce ) );

    let mut opts = OpenOptions::new();
    opts.write( true ).create_new( true );

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode( 0o600 );
    }

    let mut file = opts
        .open( &tmp_path )
        .map_err( |e| format!( "Failed to create temporary .env.enc: {}", e ) )?;

    if let Err( e ) = file.write_all( &encrypted ).and_then( |_| file.sync_all() )
    {
        let _ = fs::remove_file( &tmp_path );
        return Err( format!( "Failed to write temporary .env.enc: {}", e ) );
    }
    drop( file );

    fs::rename( &tmp_path, &enc_path ).map_err( |e| {
        let _ = fs::remove_file( &tmp_path );
        format!( "Failed to commit .env.enc: {}", e )
    } )?;

    Ok( () )
}

pub fn load_instance_env( instance_id: &str ) -> Result<HashMap<String, String>, String>
{
    crate::system::utils::validate_safe_identifier( instance_id )?;
    let instances_path = crate::system::get_instances_path();
    let inst_dir = instances_path.join( instance_id );
    load_env_from_dir( &inst_dir )
}

pub fn save_instance_env( instance_id: &str, variables: &HashMap<String, String> ) -> Result<(), String>
{
    crate::system::utils::validate_safe_identifier( instance_id )?;
    let instances_path = crate::system::get_instances_path();
    let inst_dir = instances_path.join( instance_id );
    save_env_to_dir( &inst_dir, variables )
}

pub fn ensure_encryption_initialized() -> Result<PathBuf, String>
{
    let key_path = get_master_key_path();
    get_or_create_master_key()?;
    let _ = get_machine_id();
    Ok( key_path )
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn test_host_key_derivation_consistency()
    {
        let master_key = [7u8; 32];
        let machine_id = "test-machine-12345";
        let key1 = derive_host_key( &master_key, machine_id );
        let key2 = derive_host_key( &master_key, machine_id );
        assert_eq!( key1, key2 );

        // Different machine id produces different key
        let key3 = derive_host_key( &master_key, "different-machine-99999" );
        assert_ne!( key1, key3 );
    }

    #[test]
    fn test_aes_gcm_encryption_roundtrip()
    {
        let key = [42u8; 32];
        let plaintext = "DATABASE_URL=postgres://user:pass@host/db\nAPI_KEY=sk_test_999\n";

        let encrypted = encrypt_secrets( plaintext, &key ).expect( "encryption succeeds" );
        assert!( encrypted.starts_with( MAGIC_HOST_HEADER ) );

        let decrypted = decrypt_secrets( &encrypted, &key ).expect( "decryption succeeds" );
        assert_eq!( decrypted, plaintext );
    }

    #[test]
    fn test_tampered_ciphertext_rejection()
    {
        let key = [42u8; 32];
        let plaintext = "SECRET=super_secret";
        let mut encrypted = encrypt_secrets( plaintext, &key ).unwrap();

        // Tamper with last byte (part of auth tag)
        let last = encrypted.len() - 1;
        encrypted[last] ^= 0xFF;

        let result = decrypt_secrets( &encrypted, &key );
        assert!( result.is_err(), "Tampered ciphertext must fail authentication" );
    }

    #[test]
    fn test_wrong_key_rejection()
    {
        let key1 = [1u8; 32];
        let key2 = [2u8; 32];
        let plaintext = "SECRET=topsecret";

        let encrypted = encrypt_secrets( plaintext, &key1 ).unwrap();
        let result = decrypt_secrets( &encrypted, &key2 );
        assert!( result.is_err(), "Decryption with wrong key must fail" );
    }

    #[test]
    fn test_portable_passphrase_export_import()
    {
        let plaintext = "STRIPE_KEY=sk_live_123456\nPORT=8080\n";
        let passphrase = "CorrectHorseBatteryStaple!";

        let exported = export_secrets_with_passphrase( plaintext, passphrase ).expect( "export succeeds" );
        assert!( exported.starts_with( MAGIC_PASS_HEADER ) );

        let imported = import_secrets_with_passphrase( &exported, passphrase ).expect( "import succeeds" );
        assert_eq!( imported, plaintext );

        // Wrong passphrase fails
        let wrong_result = import_secrets_with_passphrase( &exported, "WrongPassword" );
        assert!( wrong_result.is_err() );
    }

    #[test]
    fn test_parse_and_serialize_env()
    {
        let raw = "FOO=bar\n# comment\nBAZ=qux\n";
        let map = parse_env_str( raw );
        assert_eq!( map.get( "FOO" ).unwrap(), "bar" );
        assert_eq!( map.get( "BAZ" ).unwrap(), "qux" );

        let serialized = serialize_env_str( &map );
        assert!( serialized.contains( "BAZ=qux\n" ) );
        assert!( serialized.contains( "FOO=bar\n" ) );
    }

    #[test]
    fn test_save_and_load_env_to_dir_permissions()
    {
        let dir = std::env::temp_dir().join( format!(
            "aether_env_dir_test_{}_{}",
            std::process::id(),
            crate::system::utils::generate_instance_id()
        ) );
        let mut vars = HashMap::new();
        vars.insert( "DATABASE_URL".to_string(), "postgres://secret".to_string() );
        vars.insert( "PORT".to_string(), "8080".to_string() );

        save_env_to_dir( &dir, &vars ).expect( "save_env_to_dir should succeed" );
        let enc_path = dir.join( ".env.enc" );
        assert!( enc_path.exists() );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata( &enc_path ).unwrap().permissions().mode() & 0o777;
            assert_eq!( mode, 0o600 );
        }

        let loaded = load_env_from_dir( &dir ).expect( "load_env_from_dir should succeed" );
        assert_eq!( loaded, vars );

        let _ = fs::remove_dir_all( &dir );
    }
}
