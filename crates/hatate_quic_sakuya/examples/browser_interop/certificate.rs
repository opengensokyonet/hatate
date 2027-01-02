//! Temporary localhost identity. Only the public certificate and pins leave this module.
use super::Result;
use bytes::Bytes;
use kasen_handshake::{
    clock::{Clock, SystemClock},
    server::identity::CertifiedKey,
};
use nitori_crypto::Random;
use nitori_crypto_aws_lc::{AwsLcBackend, EcdsaSigningKey};
use std::{
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

pub(super) struct Identity {
    pub cert: Bytes,
    key: Bytes,
    pub pin: String,
    pub hex: String,
    pub spki: String,
}

impl Identity {
    pub fn certified(&self) -> Result<CertifiedKey<EcdsaSigningKey>> {
        Ok(CertifiedKey::new(
            vec![self.cert.clone()],
            EcdsaSigningKey::from_pkcs8(&self.key)?,
        )?)
    }

    pub fn load(files: Option<(&Path, &Path)>) -> Result<Self> {
        let temp = Temp::new()?;
        let run = |args: &[&str]| temp.openssl(args);
        let key = if let Some((cert, key)) = files {
            fs::copy(cert, temp.0.join("leaf.der"))?;
            fs::read(key)?
        } else {
            temp.generate()?;
            run(&[
                "pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-outform", "DER",
            ])?
        };
        let cert = fs::read(temp.0.join("leaf.der"))?;
        run(&[
            "x509", "-inform", "DER", "-in", "leaf.der", "-out", "leaf.pem",
        ])?;
        run(&[
            "verify",
            "-trusted",
            "leaf.pem",
            "-check_ss_sig",
            "-verify_hostname",
            "localhost",
            "leaf.pem",
        ])?;
        for ip in ["127.0.0.1", "::1"] {
            run(&[
                "verify",
                "-trusted",
                "leaf.pem",
                "-verify_ip",
                ip,
                "leaf.pem",
            ])?;
        }
        let description = String::from_utf8(run(&["x509", "-in", "leaf.pem", "-noout", "-text"])?)?;
        if description.contains("CA:TRUE") || !description.contains("ASN1 OID: prime256v1") {
            return Err("expected a P-256 leaf certificate".into());
        }
        temp.check_lifetime()?;
        run(&[
            "x509", "-in", "leaf.pem", "-pubkey", "-noout", "-out", "pub.pem",
        ])?;
        let spki = run(&["pkey", "-pubin", "-in", "pub.pem", "-outform", "DER"])?;
        let signing = EcdsaSigningKey::from_pkcs8(&key)?;
        if !spki.ends_with(signing.public_key()) {
            return Err("certificate and PKCS#8 key do not match".into());
        }
        fs::write(temp.0.join("spki.der"), spki)?;
        let digest = |file| run(&["dgst", "-sha256", "-binary", file]);
        let base64 = |data| -> Result<String> {
            fs::write(temp.0.join("hash"), data)?;
            Ok(String::from_utf8(run(&["base64", "-A", "-in", "hash"])?)?)
        };
        let hash = digest("leaf.der")?;
        let mut hex = String::new();
        for byte in &hash {
            write!(hex, "{byte:02x}")?;
        }
        Ok(Self {
            cert: cert.into(),
            key: key.into(),
            hex,
            pin: base64(hash)?,
            spki: base64(digest("spki.der")?)?,
        })
    }
}

struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!(
                "layer=tls cannot remove temporary key directory {:?}: {error}",
                self.0
            );
        }
    }
}

impl Temp {
    fn new() -> Result<Self> {
        let nonce: [u8; 16] = AwsLcBackend.random()?;
        let path = std::env::temp_dir().join(format!("hatate-{:032x}", u128::from_be_bytes(nonce)));
        let mut dir = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(&path)?;
        Ok(Self(path))
    }

    fn openssl(&self, args: &[&str]) -> Result<Vec<u8>> {
        let out = Command::new("openssl")
            .current_dir(&self.0)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| std::io::Error::new(e.kind(), format!("cannot run openssl: {e}")))?;
        if !out.status.success() {
            return Err(format!(
                "openssl {} failed: {} {}",
                args[0],
                String::from_utf8_lossy(&out.stderr),
                String::from_utf8_lossy(&out.stdout)
            )
            .into());
        }
        Ok(out.stdout)
    }

    fn generate(&self) -> Result<()> {
        // ca supports explicit UTC validity endpoints even before OpenSSL 3.4.
        fs::write(self.0.join("index"), "")?;
        fs::write(
            self.0.join("ca.cnf"),
            r#"
[ca]
default_ca = local
[local]
database = index
serial = serial
new_certs_dir = .
default_md = sha256
policy = names
x509_extensions = leaf
[names]
commonName = supplied
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1,IP:::1
"#,
        )?;
        self.openssl(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "key.pem",
            "-out",
            "leaf.csr",
            "-subj",
            "/CN=localhost",
        ])?;
        let now = SystemClock.now();
        let stamp = |seconds: i64| {
            let date = if seconds < 0 {
                now - Duration::from_secs(seconds.unsigned_abs())
            } else {
                now + Duration::from_secs(seconds.unsigned_abs())
            };
            format!(
                "{:04}{:02}{:02}{:02}{:02}{:02}Z",
                date.year(),
                u8::from(date.month()),
                date.day(),
                date.hour(),
                date.minute(),
                date.second()
            )
        };
        self.openssl(&[
            "ca",
            "-batch",
            "-selfsign",
            "-rand_serial",
            "-config",
            "ca.cnf",
            "-keyfile",
            "key.pem",
            "-in",
            "leaf.csr",
            "-out",
            "signed.pem",
            "-startdate",
            &stamp(-3600),
            "-enddate",
            &stamp(13 * 86400),
        ])?;
        self.openssl(&[
            "x509",
            "-in",
            "signed.pem",
            "-outform",
            "DER",
            "-out",
            "leaf.der",
        ])?;
        Ok(())
    }

    fn check_lifetime(&self) -> Result<()> {
        let dates = String::from_utf8(self.openssl(&[
            "x509", "-in", "leaf.pem", "-noout", "-dates", "-dateopt", "iso_8601",
        ])?)?;
        let mut lines = dates.lines();
        let mut read = || -> Result<_> {
            let line = lines.next().ok_or("missing certificate date")?;
            let (_, stamp) = line.split_once('=').ok_or("invalid certificate date")?;
            let mut parts = stamp
                .split(|c: char| !c.is_ascii_digit())
                .filter(|s| !s.is_empty());
            let year = stamp.get(..4).ok_or("missing year")?.parse()?;
            // The year is wider than the remaining fields.
            parts.next();
            let mut field = || -> Result<u8> { Ok(parts.next().ok_or("invalid date")?.parse()?) };
            Ok(SystemClock
                .now()
                .replace_day(1)?
                .replace_year(year)?
                .replace_month(field()?.try_into()?)?
                .replace_day(field()?)?
                .replace_hour(field()?)?
                .replace_minute(field()?)?
                .replace_second(field()?)?
                .unix_timestamp())
        };
        if read()? + 14 * 86400 < read()? {
            return Err("certificate lifetime exceeds 14 days".into());
        }
        println!("[tls] {}", dates.replace('\n', " "));
        Ok(())
    }
}
