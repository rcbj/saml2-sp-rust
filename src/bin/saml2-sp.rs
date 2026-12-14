// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use saml2_sp::{create_encryption_key_pair, create_signing_key_pair, metadata_document, read_idp_metadata, resolve_config, service_provider_subject, SIGNING_KEY_TYPES};
use serde_json::{Map, Value};

const USAGE: &str = "Usage:
  saml2-sp generate-keys --config <saml.json> [--key-type <type>] [--cn <name>] [--entity-id <url>] [--days <n>] [--bits <n>] [--force]
  saml2-sp generate-keys --key <file> --cert <file> [--key-type <type>] [--cn <name>] [--entity-id <url>] [--days <n>] [--bits <n>] [--force]
      A new signing key and a self-signed certificate, written where the configuration's privateKey and
      certificate point (or to --key and --cert). Refuses to replace existing files without --force.
      --key-type is rsa-2048, rsa-3072 (the default, or rsa-<--bits>), rsa-4096, ec-p256, ec-p384, ec-p521,
      ml-dsa-44, ml-dsa-65, ml-dsa-87, slh-dsa-sha2-128s or slh-dsa-shake-128s.

  saml2-sp generate-keys --encryption ml-kem-768 [--config <saml.json> | --key <file> --cert <file> --enc-key <file> --enc-cert <file>] [--force]
      An ML-KEM-512/768/1024 decryption key and its certificate (keyUsage keyEncipherment), issued by the
      existing signing key and certificate (an ML-KEM key cannot sign), written where the configuration's
      encryptionPrivateKey and encryptionCertificate point (or to --enc-key and --enc-cert). The signing
      pair is left as it is.
      The subject is CN=<--cn, default 'saml2-sp service provider'>, O=saml2-sp, and the entityID
      (--entity-id, else the configuration's entityId) as a subjectAltName URI: never a bare host.

  saml2-sp metadata --config <saml.json> [--out <file>] [--entity-id <url>] [--acs-url <url>]
      This service provider's SAML metadata, from the configuration and its certificate. Written to
      --out, or to standard output. --entity-id and --acs-url replace the file's values for this run.

  saml2-sp summarize-idp
      Read identity-provider metadata on standard input. Write its entityID, its SSO URL, and one
      artifact-resolution URL per line.";

fn main() {
    if let Err(error) = run(std::env::args().skip(1).collect()) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run(argv: Vec<String>) -> Result<(), String> {
    let (command, args) = parse_args(&argv)?;
    if command.is_empty() || args.get("help").map(String::as_str) == Some("true") || command == "help" {
        println!("{USAGE}");
        return Ok(());
    }
    match command.as_str() {
        "generate-keys" => generate_keys(&args),
        "metadata" => write_metadata(&args),
        "summarize-idp" => summarize(),
        other => Err(format!("unknown command {other}\n\n{USAGE}")),
    }
}

fn parse_args(argv: &[String]) -> Result<(String, BTreeMap<String, String>), String> {
    let (command, rest) = if argv.is_empty() { (String::new(), &[][..]) } else { (argv[0].clone(), &argv[1..]) };
    let mut args = BTreeMap::new();
    let mut index = 0;
    while index < rest.len() {
        let item = &rest[index];
        if !item.starts_with("--") {
            return Err(format!("unexpected argument {item}\n\n{USAGE}"));
        }
        let key = &item[2..];
        if key == "force" || key == "help" {
            args.insert(key.to_string(), "true".to_string());
            index += 1;
            continue;
        }
        if index + 1 >= rest.len() || rest[index + 1].starts_with("--") {
            return Err(format!("--{key} needs a value\n\n{USAGE}"));
        }
        args.insert(key.to_string(), rest[index + 1].clone());
        index += 2;
    }
    Ok((command, args))
}

struct Locations { key: String, cert: String, cn: String, entity_id: String, enc_key: String, enc_cert: String }

fn generate_keys(args: &BTreeMap<String, String>) -> Result<(), String> {
    let paths = key_paths(args)?;
    if let Some(level) = args.get("encryption") {
        return generate_encryption_key(args, &paths, level);
    }
    if args.get("force").map(String::as_str) != Some("true") && (exists(&paths.key) || exists(&paths.cert)) {
        let which = if exists(&paths.key) { &paths.key } else { &paths.cert };
        return Err(format!("{which} already exists; pass --force to replace the key pair.\nReplacing it means giving the identity provider the new metadata before the next sign-in."));
    }
    let days = match args.get("days").map(String::as_str) {
        Some(raw) if !raw.is_empty() => raw.parse::<i64>().ok().filter(|n| *n > 0).ok_or_else(|| "--days must be a positive whole number".to_string())?,
        _ => 1095,
    };
    let bits = match args.get("bits").map(String::as_str) {
        Some(raw) if !raw.is_empty() => {
            let n = raw.parse::<usize>().unwrap_or(0);
            if n != 2048 && n != 3072 && n != 4096 { return Err("--bits must be 2048, 3072 or 4096".to_string()); }
            n
        }
        _ => 3072,
    };
    let subject = service_provider_subject(&paths.cn, &paths.entity_id);
    let key_type = args.get("key-type").cloned().unwrap_or_else(|| format!("rsa-{bits}"));
    if !SIGNING_KEY_TYPES.contains(&key_type.as_str()) {
        return Err(format!("--key-type must be one of {}", SIGNING_KEY_TYPES.join(", ")));
    }
    let pair = create_signing_key_pair(&subject, days, &key_type).map_err(|e| e.to_string())?;
    write_mode(&paths.key, &pair.private_key_pem, 0o600)?;
    write_mode(&paths.cert, &pair.certificate_pem, 0o644)?;
    println!("Wrote the private key  {} (mode 600)", paths.key);
    println!("Wrote the certificate  {}", paths.cert);
    println!("  subject   CN={}, O={}", subject.common_name, subject.organization);
    if !subject.uris.is_empty() { println!("  altname   URI:{}", subject.uris.join(", URI:")); }
    println!("  valid to  {}", pair.valid_to());
    println!("  sha256    {}", pair.fingerprint256());
    Ok(())
}

fn generate_encryption_key(args: &BTreeMap<String, String>, paths: &Locations, level: &str) -> Result<(), String> {
    let level: u16 = match level {
        "ml-kem-512" => 512,
        "ml-kem-768" => 768,
        "ml-kem-1024" => 1024,
        _ => return Err("--encryption must be ml-kem-512, ml-kem-768 or ml-kem-1024".to_string()),
    };
    let (enc_key, enc_cert) = (paths.enc_key.clone(), paths.enc_cert.clone());
    if enc_key.is_empty() || enc_cert.is_empty() {
        return Err(format!("--encryption needs the configuration's encryptionPrivateKey and encryptionCertificate, or --enc-key and --enc-cert\n\n{USAGE}"));
    }
    if args.get("force").map(String::as_str) != Some("true") && (exists(&enc_key) || exists(&enc_cert)) {
        return Err(format!("{enc_key} or {enc_cert} already exists; pass --force to replace the encryption key."));
    }
    let issuer_key = std::fs::read_to_string(&paths.key).map_err(|e| format!("the signing key {} cannot be read: {e}", paths.key))?;
    let issuer_cert = std::fs::read_to_string(&paths.cert).map_err(|e| format!("the signing certificate {} cannot be read: {e}", paths.cert))?;
    let days = args.get("days").and_then(|d| d.parse::<i64>().ok()).filter(|d| *d > 0).unwrap_or(1095);
    let subject = service_provider_subject(&paths.cn, &paths.entity_id);
    let pair = create_encryption_key_pair(&subject, days, level, &issuer_key, &issuer_cert).map_err(|e| e.to_string())?;
    write_mode(&enc_key, &pair.private_key_pem, 0o600)?;
    write_mode(&enc_cert, &pair.certificate_pem, 0o644)?;
    println!("Wrote the ML-KEM-{level} decryption key  {enc_key} (mode 600)");
    println!("Wrote its certificate              {enc_cert}");
    println!("  valid to  {}", pair.valid_to());
    println!("  sha256    {}", pair.fingerprint256());
    Ok(())
}

fn key_paths(args: &BTreeMap<String, String>) -> Result<Locations, String> {
    let mut key = args.get("key").cloned().unwrap_or_default();
    let mut enc_key = args.get("enc-key").cloned().unwrap_or_default();
    let mut enc_cert = args.get("enc-cert").cloned().unwrap_or_default();
    let mut cert = args.get("cert").cloned().unwrap_or_default();
    let cn = args.get("cn").cloned().unwrap_or_default();
    let mut entity_id = args.get("entity-id").cloned().unwrap_or_default();
    if let Some(config_path) = args.get("config") {
        let raw = read_object(config_path)?;
        let base = abs_path(config_path).parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        let at = |value: &str, what: &str| -> Result<String, String> {
            if value.is_empty() || value.contains("-----BEGIN ") || value.starts_with("env:") {
                return Err(format!("{config_path}'s {what} must be a file path for generate-keys to write to"));
            }
            let text = value.strip_prefix("file:").unwrap_or(value);
            let path = if Path::new(text).is_absolute() { PathBuf::from(text) } else { base.join(text) };
            Ok(abs_path(path.to_string_lossy().as_ref()).to_string_lossy().to_string())
        };
        if key.is_empty() { key = at(&raw_string(&raw, "privateKey"), "privateKey")?; }
        if cert.is_empty() { cert = at(&raw_string(&raw, "certificate"), "certificate")?; }
        if entity_id.is_empty() { entity_id = raw_string(&raw, "entityId"); }
        if enc_key.is_empty() && !raw_string(&raw, "encryptionPrivateKey").is_empty() { enc_key = at(&raw_string(&raw, "encryptionPrivateKey"), "encryptionPrivateKey")?; }
        if enc_cert.is_empty() && !raw_string(&raw, "encryptionCertificate").is_empty() { enc_cert = at(&raw_string(&raw, "encryptionCertificate"), "encryptionCertificate")?; }
    }
    if key.is_empty() || cert.is_empty() {
        return Err(format!("generate-keys needs --config, or --key and --cert\n\n{USAGE}"));
    }
    let enc_key = if enc_key.is_empty() { enc_key } else { abs_string(&enc_key) };
    let enc_cert = if enc_cert.is_empty() { enc_cert } else { abs_string(&enc_cert) };
    Ok(Locations { key: abs_string(&key), cert: abs_string(&cert), cn, entity_id, enc_key, enc_cert })
}

fn write_metadata(args: &BTreeMap<String, String>) -> Result<(), String> {
    let config_path = args.get("config").map(String::as_str).unwrap_or("");
    if config_path.is_empty() { return Err(format!("metadata needs --config\n\n{USAGE}")); }
    let mut raw = read_object(config_path)?;
    raw.remove("idpCa");
    // The metadata carries the SAML key pair only; the receiver's own TLS client
    // identity (ssf.clientCertificate / ssf.clientKey) is not needed, and may not
    // exist yet (the install script writes the metadata before the realm issues it).
    raw.remove("ssf");
    if let Some(entity) = args.get("entity-id").filter(|v| !v.is_empty()) { raw.insert("entityId".into(), Value::String(entity.clone())); }
    if let Some(acs) = args.get("acs-url").filter(|v| !v.is_empty()) { raw.insert("acsUrl".into(), Value::String(acs.clone())); }
    let base = abs_path(config_path).parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    let cfg = resolve_config(&raw, &base).map_err(|e| e.to_string())?;
    let xml = metadata_document(&cfg);
    if let Some(target) = args.get("out").filter(|v| !v.is_empty()) {
        let target = abs_string(target);
        write_mode(&target, &xml, 0o644)?;
        println!("Wrote the service provider metadata to {target}");
        return Ok(());
    }
    print!("{xml}");
    let _ = std::io::stdout().flush();
    Ok(())
}

fn summarize() -> Result<(), String> {
    let mut raw = Vec::new();
    std::io::stdin().take(2 * 1024 * 1024).read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw);
    let meta = read_idp_metadata(&text).map_err(|e| e.to_string())?;
    println!("{}", meta.entity_id);
    let sso = meta.sso.get("redirect").cloned().filter(|v| !v.is_empty()).or_else(|| meta.sso.get("post").cloned()).unwrap_or_default();
    println!("{sso}");
    let mut indexes: Vec<i32> = meta.artifact_resolution_services.keys().copied().collect();
    indexes.sort_unstable();
    for index in indexes {
        if let Some(url) = meta.artifact_resolution_services.get(&index) { println!("{url}"); }
    }
    Ok(())
}

fn read_object(path: &str) -> Result<Map<String, Value>, String> {
    let raw = std::fs::read(path).map_err(|e| e.to_string())?;
    let parsed: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    parsed.as_object().cloned().ok_or_else(|| format!("{path} is not a JSON object"))
}

fn raw_string(obj: &Map<String, Value>, key: &str) -> String {
    obj.get(key).and_then(|v| v.as_str()).unwrap_or("").to_string()
}

fn exists(path: &str) -> bool { Path::new(path).exists() }

fn abs_path(path: &str) -> PathBuf {
    let path = PathBuf::from(path);
    if path.is_absolute() { path } else { std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(path) }
}

fn abs_string(path: &str) -> String { abs_path(path).to_string_lossy().to_string() }

fn write_mode(path: &str, text: &str, mode: u32) -> Result<(), String> {
    if let Some(dir) = Path::new(path).parent() {
        if !dir.as_os_str().is_empty() { std::fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
    }
    std::fs::write(path, text).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    }
    let _ = mode;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The install script writes the SP metadata before the realm issues the
    /// receiver its TLS client certificate, so a configuration naming
    /// `ssf.clientCertificate` files that do not exist yet still has metadata;
    /// and a generated key pair is named for the demo, with its entityID.
    #[test]
    fn metadata_needs_no_ssf_client_files_and_keys_are_named() {
        let dir = std::env::temp_dir().join(format!("saml2-sp-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("generated")).unwrap();
        let config = dir.join("saml.json");
        std::fs::write(&config, r#"{"entityId": "http://localhost:3047/saml/metadata", "acsUrl": "http://localhost:3047/saml/acs",
            "privateKey": "file:generated/sp.key", "certificate": "file:generated/sp.crt", "idpMetadata": "file:generated/idp-metadata.xml",
            "ssf": {"transmitter": "https://localhost:8081", "clientCertificate": "generated/ssf-client.crt", "clientKey": "generated/ssf-client.key"}}"#).unwrap();
        let config = config.to_string_lossy().to_string();
        let args = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<BTreeMap<_, _>>();
        generate_keys(&args(&[("config", &config), ("cn", "saml2-sp-rust demo SP"), ("bits", "2048")])).unwrap();
        let pem = std::fs::read_to_string(dir.join("generated/sp.crt")).unwrap();
        let der = pem.lines().filter(|l| !l.starts_with("-----")).collect::<String>();
        let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, der).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert_eq!(cert.subject().to_string(), "CN=saml2-sp-rust demo SP, O=saml2-sp");
        assert!(format!("{:?}", cert.subject_alternative_name().unwrap().unwrap().value).contains("http://localhost:3047/saml/metadata"));
        let out = dir.join("generated/sp-metadata.xml").to_string_lossy().to_string();
        write_metadata(&args(&[("config", &config), ("out", &out)])).unwrap();
        assert!(std::fs::read_to_string(&out).unwrap().contains("entityID=\"http://localhost:3047/saml/metadata\""));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
