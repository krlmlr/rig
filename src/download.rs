use futures::future;
use futures::stream::{FuturesUnordered, StreamExt};
use std::env;
use std::error::Error;
use std::ffi::OsStr;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::ffi::OsString;
use std::fs;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use std::time::SystemTime;

#[cfg(target_os = "windows")]
use clap::ArgMatches;

use filetime::FileTime;
use log::*;
use reqwest::Certificate;
use reqwest::StatusCode;
use simple_error::bail;

use crate::output::OUTPUT;
#[cfg(target_os = "windows")]
use crate::resolve::get_resolve;
#[cfg(target_os = "windows")]
use crate::rversion::Rversion;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use crate::utils::*;

// ------------------------------------------------------------------------
// HTTP client construction
// ------------------------------------------------------------------------

// Build a reqwest client that respects user-provided CA bundles.
//
// In addition to the OS native root certificates that reqwest already loads
// (via `rustls-tls-native-roots`), this honors the conventional environment
// variables used by curl, OpenSSL, Python, etc., so a user behind a MITM
// proxy that installs a custom CA can point rig at it without recompiling:
//
//   SSL_CERT_FILE / CURL_CA_BUNDLE - PEM bundle of extra root certs
//   SSL_CERT_DIR                   - directory of PEM root certs (PATH-style)
//
// If the variables are unset or point at unreadable files, we log a warning
// and fall back to a default client rather than failing outright.
pub fn build_client() -> reqwest::Client {
    match build_client_inner() {
        Ok(client) => client,
        Err(err) => {
            warn!(
                "Failed to build HTTP client with custom CA certificates: {}. \
                 Falling back to default client.",
                err
            );
            reqwest::Client::new()
        }
    }
}

fn build_client_inner() -> Result<reqwest::Client, Box<dyn Error>> {
    let mut builder = reqwest::Client::builder();
    for cert in extra_root_certificates()? {
        builder = builder.add_root_certificate(cert);
    }
    Ok(builder.build()?)
}

fn extra_root_certificates() -> Result<Vec<Certificate>, Box<dyn Error>> {
    let files: Vec<PathBuf> = ["SSL_CERT_FILE", "CURL_CA_BUNDLE"]
        .iter()
        .filter_map(|var| {
            env::var_os(var).filter(|v| !v.is_empty()).map(|v| {
                let path = PathBuf::from(v);
                info!("Loading extra CA bundle from ${}={}", var, path.display());
                path
            })
        })
        .collect();

    let dirs: Vec<PathBuf> = env::var_os("SSL_CERT_DIR")
        .map(|v| {
            env::split_paths(&v)
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        })
        .unwrap_or_default();

    load_extra_root_certificates(&files, &dirs)
}

fn load_extra_root_certificates(
    files: &[PathBuf],
    dirs: &[PathBuf],
) -> Result<Vec<Certificate>, Box<dyn Error>> {
    let mut certs: Vec<Certificate> = Vec::new();

    for path in files {
        let bytes = fs::read(path)
            .map_err(|e| format!("Cannot read CA bundle {}: {}", path.display(), e))?;
        let cert = Certificate::from_pem(&bytes)
            .map_err(|e| format!("Cannot parse CA bundle {}: {}", path.display(), e))?;
        certs.push(cert);
    }

    for dir in dirs {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(err) => {
                warn!("Cannot read $SSL_CERT_DIR entry {}: {}", dir.display(), err);
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(err) => {
                    warn!("Cannot read CA certificate {}: {}", path.display(), err);
                    continue;
                }
            };
            // SSL_CERT_DIR is allowed to contain unrelated files (README,
            // hash-rehash symlinks pointing elsewhere, etc). Skip anything
            // that is not obviously PEM rather than feeding bad bytes into
            // the TLS stack, which would fail the whole client build.
            if !looks_like_pem(&bytes) {
                debug!("Skipping non-PEM file in $SSL_CERT_DIR: {}", path.display());
                continue;
            }
            match Certificate::from_pem(&bytes) {
                Ok(cert) => {
                    debug!("Loaded CA certificate from {}", path.display());
                    certs.push(cert);
                }
                Err(err) => {
                    warn!(
                        "Cannot parse CA certificate {} (from $SSL_CERT_DIR): {}",
                        path.display(),
                        err
                    );
                }
            }
        }
    }

    Ok(certs)
}

fn looks_like_pem(bytes: &[u8]) -> bool {
    // A PEM certificate must contain at least one BEGIN CERTIFICATE marker.
    // We scan the whole buffer, not just the prefix, because SSL_CERT_DIR
    // files sometimes start with a comment block.
    const MARKER: &[u8] = b"-----BEGIN CERTIFICATE-----";
    bytes.windows(MARKER.len()).any(|w| w == MARKER)
}

// ------------------------------------------------------------------------
// synchronous API
// ------------------------------------------------------------------------

#[cfg(target_os = "windows")]
pub fn download_r(args: &ArgMatches) -> Result<(Rversion, OsString), Box<dyn Error>> {
    let version = get_resolve(args)?;
    let version2 = version.to_owned();
    let ver = version2.version;
    let url: String = match &version.url {
        Some(s) => s.to_string(),
        None => {
            OUTPUT.error(&format!(
                "Cannot find a download url for R version {}",
                ver.as_ref().unwrap_or(&"???".to_string())
            ));
            error!(
                "Cannot find a download url for R version {}",
                ver.as_ref().unwrap_or(&"???".to_string())
            );
            bail!(
                "Cannot find a download url for R version {}",
                ver.unwrap_or("???".to_string())
            )
        }
    };
    let mut filename = OsString::new();
    filename.push(version2.arch.unwrap_or("".to_string()));
    filename.push("-");
    filename.push(basename(&url).unwrap_or("foo"));
    let filename_path = Path::new(&filename);
    let tmp_dir = std::env::temp_dir().join("rig");
    let target = tmp_dir.join(&filename);
    if target.exists() && not_too_old(&target) {
        OUTPUT.success(&format!(
            "{} is cached at {}",
            filename_path.display(),
            target.display()
        ));
        info!(
            "{} is cached at {}",
            filename_path.display(),
            target.display()
        );
    } else {
        OUTPUT.status(&format!("Downloading {} -> {}", url, target.display()));
        info!("Downloading {} -> {}", url, target.display());
        let client = &build_client();
        download_file(client, &url, target.as_os_str())?;
    }

    Ok((version, target.into_os_string()))
}

#[cfg(target_os = "macos")]
pub fn download_file_sync(
    url: &str,
    filename: &str,
    infinite_cache: bool,
) -> Result<OsString, Box<dyn Error>> {
    let tmp_dir = std::env::temp_dir().join("rig");
    let target = tmp_dir.join(&filename);
    if target.exists() && (infinite_cache || not_too_old(&target)) {
        OUTPUT.success(&format!("{} is cached at {}", filename, target.display()));
        info!("{} is cached at {}", filename, target.display());
    } else {
        OUTPUT.status(&format!("Downloading {} -> {}", url, target.display()));
        info!("Downloading {} -> {}", url, target.display());
        let client = &build_client();
        download_file(client, url, target.as_os_str())?;
    }

    Ok(target.into_os_string())
}

#[tokio::main]
pub async fn download_file(
    client: &reqwest::Client,
    url: &str,
    opath: &OsStr,
) -> Result<(), Box<dyn Error>> {
    let mut path = opath.to_os_string();
    path.push(".tmp");
    let path = Path::new(&path);
    let resp = client.get(url).send().await;
    let resp = match resp {
        Ok(resp) => resp.error_for_status(),
        Err(err) => {
            OUTPUT.error(&format!("HTTP error at {}: {}", url, err.to_string()));
            error!("HTTP error at {}: {}", url, err.to_string());
            bail!("HTTP error at {}: {}", url, err.to_string())
        }
    };
    let resp = match resp {
        Ok(resp) => resp,
        Err(err) => {
            OUTPUT.error(&format!("HTTP error at {}: {}", url, err.to_string()));
            error!("HTTP error at {}: {}", url, err.to_string());
            bail!("HTTP error at {}: {}", url, err.to_string())
        }
    };

    // If dirname(path) is / then this is None
    let dir = Path::new(&path).parent();
    match dir {
        Some(dir) => {
            match std::fs::create_dir_all(dir) {
                Err(err) => {
                    let dir = dir.to_str().unwrap_or_else(|| "???");
                    OUTPUT.error(&format!(
                        "Cannot create directory {}: {}",
                        dir,
                        err.to_string()
                    ));
                    error!("Cannot create directory {}: {}", dir, err.to_string());
                    bail!("Cannot create directory {}: {}", dir, err.to_string())
                }
                _ => {}
            };
        }
        None => {}
    };
    let file = File::create(&path);
    let mut file = match file {
        Ok(file) => file,
        Err(err) => {
            OUTPUT.error(&format!(
                "Cannot create file '{}': {}",
                path.display(),
                err.to_string()
            ));
            error!(
                "Cannot create file '{}': {}",
                path.display(),
                err.to_string()
            );
            bail!(
                "Cannot create file '{}': {}",
                path.display(),
                err.to_string()
            )
        }
    };
    let mut stream = resp.bytes_stream();

    while let Some(item) = stream.next().await {
        let chunk = match item {
            Ok(chunk) => chunk,
            Err(err) => {
                OUTPUT.error(&format!("HTTP error at {}: {}", url, err.to_string()));
                error!("HTTP error at {}: {}", url, err.to_string());
                bail!("HTTP error at {}: {}", url, err.to_string())
            }
        };
        match file.write(&chunk) {
            Err(err) => {
                OUTPUT.error(&format!(
                    "Failed to write to file {}: {}",
                    path.display(),
                    err.to_string()
                ));
                error!(
                    "Failed to write to file {}: {}",
                    path.display(),
                    err.to_string()
                );
                bail!(
                    "Failed to write to file {}: {}",
                    path.display(),
                    err.to_string()
                )
            }
            _ => {}
        };
    }

    match std::fs::rename(Path::new(&path), Path::new(&opath)) {
        Err(err) => {
            OUTPUT.error(&format!(
                "Failed to rename downloaded file: {}",
                err.to_string()
            ));
            error!("Failed to rename downloaded file: {}", err.to_string());
            bail!("Failed to rename downloaded file: {}", err.to_string())
        }
        _ => {}
    };

    Ok(())
}

pub fn download_json_sync(urls: Vec<String>) -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    let client = build_client();
    let client = &client;
    let resp = download_json_(client, urls)?;
    return Ok(resp);
}

async fn download_if_newer(
    client: &reqwest::Client,
    url: &str,
    local_path: &PathBuf,
    etag: Option<&str>,
) -> Result<(bool, Option<String>), Box<dyn Error>> {
    let mut req = client.get(url);
    if local_path.exists() {
        if let Some(etag_value) = etag {
            req = req.header("If-None-Match", etag_value);
        }
    }
    info!("Checking for updates for {}", local_path.display());
    let resp = req.send().await?;

    match resp.status() {
        StatusCode::NOT_MODIFIED => {
            filetime::set_file_mtime(local_path, FileTime::now())?;
            Ok((false, None))
        }

        StatusCode::OK => {
            // 200 → new content
            // Extract etag from response headers
            let new_etag = resp
                .headers()
                .get("etag")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());

            let bytes = resp.bytes().await?;
            fs::write(local_path, &bytes)?;
            Ok((true, new_etag))
        }

        status => {
            OUTPUT.error(&format!("Failed to download {}, status: {}", url, status));
            error!("Failed to download {}, status: {}", url, status);
            bail!("Failed to download {}, status: {}", url, status);
        }
    }
}

#[tokio::main]
pub async fn download_if_newer__(
    url: &str,
    local_path: &PathBuf,
    client: Option<&reqwest::Client>,
) -> Result<(bool, Option<String>), Box<dyn Error>> {
    let client_ = match client {
        Some(c) => c,
        None => &build_client(),
    };
    download_if_newer(client_, url, local_path, None).await
}

pub fn download_if_newer_(
    url: &str,
    local_path: &PathBuf,
    update_older: Option<Duration>,
    client: Option<&reqwest::Client>,
) -> Result<(bool, Option<String>), Box<dyn Error>> {
    let update_older = match update_older {
        Some(dur) => dur,
        None => Duration::from_hours(24),
    };

    if local_path.exists() {
        let metadata = fs::metadata(local_path)?;
        let modified = metadata.modified()?;
        let elapsed = SystemTime::now().duration_since(modified)?;

        if elapsed < update_older {
            // File is newer than the threshold, skip update
            info!("{} is up to date, skipping download", local_path.display());
            return Ok((false, None));
        }
    }

    download_if_newer__(url, local_path, client)
}

/// Try to download from multiple URLs, using the first one that succeeds (async).
async fn download_first_available(
    client: &reqwest::Client,
    urls: &[&str],
    local_path: &PathBuf,
    etag: Option<&str>,
) -> Result<(bool, Option<String>), Box<dyn Error>> {
    let mut last_error = None;

    for url in urls {
        info!("Trying to download from {}", url);
        match download_if_newer(client, url, local_path, etag).await {
            Ok((downloaded, etag)) => {
                info!("Successfully downloaded from {}", url);
                return Ok((downloaded, etag));
            }
            Err(e) => {
                warn!("Failed to download from {}: {}", url, e);
                last_error = Some(e);
            }
        }
    }

    match last_error {
        Some(e) => {
            OUTPUT.error("All download URLs failed.");
            error!("All download URLs failed. Last error: {}", e);
            bail!("All download URLs failed. Last error: {}", e)
        }
        None => {
            OUTPUT.error("No URLs provided.");
            error!("No URLs provided.");
            bail!("No URLs provided")
        }
    }
}

/// Try to download from multiple URLs, using the first one that succeeds (sync wrapper).
/// Returns Ok((true, etag)) if a new file was downloaded, Ok((false, None)) if existing file is up to date,
/// or Err if all URLs failed.
pub fn download_first_available_(
    urls: &[&str],
    local_path: &PathBuf,
    update_older: Option<Duration>,
    client: Option<&reqwest::Client>,
    etag: Option<&str>,
) -> Result<(bool, Option<String>), Box<dyn Error>> {
    let update_older = match update_older {
        Some(dur) => dur,
        None => Duration::from_hours(24),
    };

    if local_path.exists() {
        let metadata = fs::metadata(local_path)?;
        let modified = metadata.modified()?;
        let elapsed = SystemTime::now().duration_since(modified)?;

        if elapsed < update_older {
            // File is newer than the threshold, skip update
            info!("{} is up to date, skipping download", local_path.display());
            return Ok((false, None));
        }
    }

    let client_ = match client {
        Some(c) => c,
        None => &build_client(),
    };

    download_first_available__(client_, urls, local_path, etag)
}

/// Download multiple files concurrently, each from a list of candidate URLs.
/// Each download will try its URLs in order until one succeeds.
/// Returns a vector of results, one for each download request.
/// Each result is Ok((true, etag)) if downloaded, Ok((false, None)) if cached, or Err if all URLs failed.
#[cfg(test)]
pub fn download_multiple_first_available_(
    downloads: Vec<(Vec<String>, PathBuf)>,
    update_older: Option<Duration>,
    client: Option<&reqwest::Client>,
) -> Vec<Result<(bool, Option<String>), Box<dyn Error>>> {
    let update_older = match update_older {
        Some(dur) => dur,
        None => Duration::from_hours(24),
    };

    let client_ = match client {
        Some(c) => c,
        None => &build_client(),
    };

    download_multiple_first_available__(client_, downloads, update_older)
}

#[cfg(test)]
#[tokio::main]
async fn download_multiple_first_available__(
    client: &reqwest::Client,
    downloads: Vec<(Vec<String>, PathBuf)>,
    update_older: Duration,
) -> Vec<Result<(bool, Option<String>), Box<dyn Error>>> {
    download_multiple_first_available(client, downloads, update_older).await
}

/// Async implementation: download multiple files concurrently.
#[cfg(test)]
async fn download_multiple_first_available(
    client: &reqwest::Client,
    downloads: Vec<(Vec<String>, PathBuf)>,
    update_older: Duration,
) -> Vec<Result<(bool, Option<String>), Box<dyn Error>>> {
    future::join_all(downloads.into_iter().map(|(urls, local_path)| async move {
        // Check if file is up to date before attempting download
        if local_path.exists() {
            let metadata = fs::metadata(&local_path)?;
            let modified = metadata.modified()?;
            let elapsed = SystemTime::now().duration_since(modified)?;

            if elapsed < update_older {
                info!("{} is up to date, skipping download", local_path.display());
                return Ok((false, None));
            }
        }

        // Convert Vec<String> to Vec<&str> for download_first_available
        let url_refs: Vec<&str> = urls.iter().map(|s| s.as_str()).collect();
        download_first_available(client, &url_refs, &local_path, None).await
    }))
    .await
}

/// Download multiple files with a progress callback.
/// The callback is called with (index, result) as each download completes.
pub fn download_multiple_first_available_with_progress<F>(
    downloads: Vec<(Vec<String>, PathBuf)>,
    update_older: Option<Duration>,
    client: Option<&reqwest::Client>,
    progress_callback: F,
) where
    F: FnMut(usize, &Result<(bool, Option<String>), Box<dyn Error>>),
{
    let update_older = match update_older {
        Some(dur) => dur,
        None => Duration::from_hours(24),
    };

    let client_ = match client {
        Some(c) => c,
        None => &build_client(),
    };

    download_multiple_with_progress_async(client_, downloads, update_older, progress_callback);
}

#[tokio::main]
async fn download_multiple_with_progress_async<F>(
    client: &reqwest::Client,
    downloads: Vec<(Vec<String>, PathBuf)>,
    update_older: Duration,
    mut progress_callback: F,
) where
    F: FnMut(usize, &Result<(bool, Option<String>), Box<dyn Error>>),
{
    let mut futures = FuturesUnordered::new();

    for (idx, (urls, local_path)) in downloads.into_iter().enumerate() {
        let client = client.clone();
        futures.push(async move {
            let result: Result<(bool, Option<String>), Box<dyn Error>> = async {
                // Check if file is up to date before attempting download
                if local_path.exists() {
                    let metadata = fs::metadata(&local_path)?;
                    let modified = metadata.modified()?;
                    let elapsed = SystemTime::now().duration_since(modified)?;

                    if elapsed < update_older {
                        info!("{} is up to date, skipping download", local_path.display());
                        return Ok((false, None));
                    }
                }

                // Convert Vec<String> to Vec<&str> for download_first_available
                let url_refs: Vec<&str> = urls.iter().map(|s| s.as_str()).collect();
                download_first_available(&client, &url_refs, &local_path, None).await
            }
            .await;

            (idx, result)
        });
    }

    // Process results as they complete
    while let Some((idx, result)) = futures.next().await {
        progress_callback(idx, &result);
    }
}

#[tokio::main]
async fn download_first_available__(
    client: &reqwest::Client,
    urls: &[&str],
    local_path: &PathBuf,
    etag: Option<&str>,
) -> Result<(bool, Option<String>), Box<dyn Error>> {
    download_first_available(client, urls, local_path, etag).await
}

#[tokio::main]
async fn download_json_(
    client: &reqwest::Client,
    urls: Vec<String>,
) -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    let resp = download_json(client, urls).await?;
    return Ok(resp);
}

// ------------------------------------------------------------------------
// asynchronous API
// ------------------------------------------------------------------------

pub async fn download_json(
    client: &reqwest::Client,
    urls: Vec<String>,
) -> Result<Vec<serde_json::Value>, Box<dyn Error>> {
    let vers: Vec<Result<serde_json::Value, Box<dyn Error>>> =
        future::join_all(urls.into_iter().map(|url| async move {
            let json = client
                .get(url)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            Ok(json)
        }))
        .await;

    let mut vers2: Vec<serde_json::Value> = vec![];

    for v in vers {
        match v {
            Ok(v) => vers2.push(v),
            Err(e) => {
                OUTPUT.error(&format!("Cannot download JSON: {}", e.to_string()));
                error!("Cannot download JSON: {}", e.to_string());
                bail!("Cannot download JSON: {}", e.to_string())
            }
        };
    }

    Ok(vers2)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn test_download_multiple_first_available_no_downloads() {
        let downloads: Vec<(Vec<String>, PathBuf)> = vec![];
        let results = download_multiple_first_available_(downloads, None, None);
        assert_eq!(results.len(), 0);
    }

    #[tokio::test]
    async fn test_download_multiple_first_available_all_success() {
        let mock_server = MockServer::start().await;

        // Mock responses for two files
        Mock::given(method("GET"))
            .and(path("/file1.txt"))
            .respond_with(ResponseTemplate::new(200).set_body_string("content1"))
            .mount(&mock_server)
            .await;

        Mock::given(method("GET"))
            .and(path("/file2.txt"))
            .respond_with(ResponseTemplate::new(200).set_body_string("content2"))
            .mount(&mock_server)
            .await;

        let tmp_dir = std::env::temp_dir();
        let file1_path = tmp_dir.join("test_download_concurrent_file1.txt");
        let file2_path = tmp_dir.join("test_download_concurrent_file2.txt");

        // Clean up any existing files
        let _ = std::fs::remove_file(&file1_path);
        let _ = std::fs::remove_file(&file2_path);

        let downloads = vec![
            (
                vec![format!("{}/file1.txt", mock_server.uri())],
                file1_path.clone(),
            ),
            (
                vec![format!("{}/file2.txt", mock_server.uri())],
                file2_path.clone(),
            ),
        ];

        let client = reqwest::Client::new();
        let results =
            download_multiple_first_available(&client, downloads, Duration::from_hours(24)).await;

        assert_eq!(results.len(), 2);
        assert!(results[0].is_ok());
        assert!(results[1].is_ok());
        assert_eq!(results[0].as_ref().unwrap().0, true); // Downloaded
        assert_eq!(results[1].as_ref().unwrap().0, true); // Downloaded

        // Verify files exist
        assert!(file1_path.exists());
        assert!(file2_path.exists());

        // Clean up
        let _ = std::fs::remove_file(&file1_path);
        let _ = std::fs::remove_file(&file2_path);
    }

    #[tokio::test]
    async fn test_download_multiple_first_available_with_fallback() {
        let mock_server = MockServer::start().await;

        // File1: only respond on /mirror path (first URL will fail)
        Mock::given(method("GET"))
            .and(path("/mirror/file1.txt"))
            .respond_with(ResponseTemplate::new(200).set_body_string("content1"))
            .mount(&mock_server)
            .await;

        let tmp_dir = std::env::temp_dir();
        let file1_path = tmp_dir.join("test_download_fallback_file1.txt");

        // Clean up any existing file
        let _ = std::fs::remove_file(&file1_path);

        let downloads = vec![(
            vec![
                format!("{}/nonexistent/file1.txt", mock_server.uri()),
                format!("{}/mirror/file1.txt", mock_server.uri()),
            ],
            file1_path.clone(),
        )];

        let client = reqwest::Client::new();
        let results =
            download_multiple_first_available(&client, downloads, Duration::from_hours(24)).await;

        assert_eq!(results.len(), 1);
        assert!(results[0].is_ok());
        assert_eq!(results[0].as_ref().unwrap().0, true); // Downloaded from fallback URL

        // Verify file exists
        assert!(file1_path.exists());

        // Clean up
        let _ = std::fs::remove_file(&file1_path);
    }

    #[tokio::test]
    async fn test_download_multiple_first_available_mixed_results() {
        let mock_server = MockServer::start().await;

        // File1: success
        Mock::given(method("GET"))
            .and(path("/file1.txt"))
            .respond_with(ResponseTemplate::new(200).set_body_string("content1"))
            .mount(&mock_server)
            .await;

        // File2: all URLs will fail (404)
        Mock::given(method("GET"))
            .and(path("/file2.txt"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&mock_server)
            .await;

        let tmp_dir = std::env::temp_dir();
        let file1_path = tmp_dir.join("test_download_mixed_file1.txt");
        let file2_path = tmp_dir.join("test_download_mixed_file2.txt");

        // Clean up any existing files
        let _ = std::fs::remove_file(&file1_path);
        let _ = std::fs::remove_file(&file2_path);

        let downloads = vec![
            (
                vec![format!("{}/file1.txt", mock_server.uri())],
                file1_path.clone(),
            ),
            (
                vec![format!("{}/file2.txt", mock_server.uri())],
                file2_path.clone(),
            ),
        ];

        let client = reqwest::Client::new();
        let results =
            download_multiple_first_available(&client, downloads, Duration::from_hours(24)).await;

        assert_eq!(results.len(), 2);
        assert!(results[0].is_ok());
        assert_eq!(results[0].as_ref().unwrap().0, true); // Success
        assert!(results[1].is_err()); // Failed

        // Verify only file1 exists
        assert!(file1_path.exists());
        assert!(!file2_path.exists());

        // Clean up
        let _ = std::fs::remove_file(&file1_path);
    }

    #[tokio::test]
    async fn test_download_multiple_first_available_all_cached() {
        let mock_server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/file1.txt"))
            .respond_with(
                ResponseTemplate::new(304), // Not Modified
            )
            .mount(&mock_server)
            .await;

        let tmp_dir = std::env::temp_dir();
        let file1_path = tmp_dir.join("test_download_cached_file1.txt");

        // Create a file that already exists
        std::fs::write(&file1_path, "existing content").unwrap();

        let downloads = vec![(
            vec![format!("{}/file1.txt", mock_server.uri())],
            file1_path.clone(),
        )];

        let client = reqwest::Client::new();
        // Set update_older to a very long time so the file is considered up-to-date
        let results = download_multiple_first_available(
            &client,
            downloads,
            Duration::from_secs(86400 * 365), // 1 year
        )
        .await;

        assert_eq!(results.len(), 1);
        assert!(results[0].is_ok());
        assert_eq!(results[0].as_ref().unwrap().0, false); // Cached, not downloaded

        // Clean up
        let _ = std::fs::remove_file(&file1_path);
    }

    // A valid self-signed PEM certificate, only used as a test fixture.
    // Generated once with `openssl req -x509 -newkey rsa:2048 -sha256 \
    //   -days 3650 -nodes -keyout /dev/null -subj /CN=rig-test-ca`.
    const TEST_CA_PEM: &[u8] = b"\
-----BEGIN CERTIFICATE-----\n\
MIIDDTCCAfWgAwIBAgIUINv3rHUoEyrUQCem31ae2W5hIhMwDQYJKoZIhvcNAQEL\n\
BQAwFjEUMBIGA1UEAwwLcmlnLXRlc3QtY2EwHhcNMjYwNDIxMTU1NDQ1WhcNMzYw\n\
NDE4MTU1NDQ1WjAWMRQwEgYDVQQDDAtyaWctdGVzdC1jYTCCASIwDQYJKoZIhvcN\n\
AQEBBQADggEPADCCAQoCggEBAN9+GWKz/aLbwWaFKDeugK7DZUTFRdOLTe/8HADf\n\
n1WgIVrdEH20wH+Ed0TXbN+ZOYqFijU6k5hTjbjXMV8SGH0yDWUjQkhWaUZJl6BM\n\
/LXvjqbaNA8SRGLr2r02rY2lTHNrR+6m1qS73yg4fN6Yad2M/6lgOYTEcUBqgutR\n\
tHfaM4wGg+Yrqfz33XrfZ/IB1q0mwXMulmeZbtM7la73iGNjh6JsA5BmiU2gY72u\n\
giiOYJom0qkI+EamW2lt+JCqyRbR+dKO0q7P+CpVC2Ofi5eermcviohQ72irFhWS\n\
RxFJJCRmm3vsEfK4QOQtw28+NAWnuzINy9uPLJrDvQXi/Y0CAwEAAaNTMFEwHQYD\n\
VR0OBBYEFMOx38qKL3Rm+QEmEHT1ZXTsaLAhMB8GA1UdIwQYMBaAFMOx38qKL3Rm\n\
+QEmEHT1ZXTsaLAhMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEB\n\
ADCFbK3mW9JnD7vGIO1Sae5ACgO6Z5dMf0o0dcLTINJR22+PrDqwpwWl0sQ3IDsj\n\
5WkuCTNawIfZh8ibt0O7zkrgLGsjgq+Fngm8czcKWUv0JwHmpghZPPUNQErE+J7d\n\
CaHy/26rGh85A5QG9QlmkamJx3wuU/MXmBByE/NksBlukKBXXlfcYR21GebAN7k8\n\
S01cmzbnY5gjdo8decSY31UplUfIzXkRXsjDNehjTa8OH6yEeb/Gv0QbbAd+kgzP\n\
u5qF7kSBmxSBb0UNx9HKcuqjfta6jsb4+51vRONaezTz++w03Sneb7XlYVqr61NH\n\
l+WOuHcGIpkJtrG2afTyS1g=\n\
-----END CERTIFICATE-----\n";

    /// Regression test for https://github.com/r-lib/rig/issues/295:
    /// a CA bundle pointed at via env-style file / dir inputs is loaded
    /// into the reqwest client without error.
    #[test]
    fn test_load_extra_root_certificates_from_file_and_dir() {
        let tmp = std::env::temp_dir().join("rig-test-ca-certs");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let bundle = tmp.join("bundle.pem");
        std::fs::write(&bundle, TEST_CA_PEM).unwrap();

        let cert_dir = tmp.join("certs.d");
        std::fs::create_dir_all(&cert_dir).unwrap();
        std::fs::write(cert_dir.join("ca.pem"), TEST_CA_PEM).unwrap();
        // A non-PEM file in the directory must be skipped with a warning,
        // not abort the whole load.
        std::fs::write(cert_dir.join("README"), b"not a cert").unwrap();

        let certs = load_extra_root_certificates(&[bundle.clone()], &[cert_dir.clone()]).unwrap();
        // One from the bundle, one from the directory (README is skipped).
        assert_eq!(certs.len(), 2);

        // Certs must be accepted by the reqwest client builder (the actual
        // DER parsing happens here, not in Certificate::from_pem).
        let mut builder = reqwest::Client::builder();
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
        builder.build().expect("client builds with extra CA roots");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_load_extra_root_certificates_missing_file_errors() {
        let missing = std::env::temp_dir().join("rig-does-not-exist.pem");
        let _ = std::fs::remove_file(&missing);
        let err = load_extra_root_certificates(&[missing], &[]).unwrap_err();
        assert!(err.to_string().contains("Cannot read CA bundle"));
    }

    #[test]
    fn test_load_extra_root_certificates_missing_dir_is_skipped() {
        let missing_dir = std::env::temp_dir().join("rig-does-not-exist-dir");
        let _ = std::fs::remove_dir_all(&missing_dir);
        let certs = load_extra_root_certificates(&[], &[missing_dir]).unwrap();
        assert!(certs.is_empty());
    }

    #[test]
    fn test_build_client_does_not_panic() {
        // build_client() must return a functional client in whatever
        // environment the test is running in; the OS native roots come
        // from reqwest's own rustls-tls-native-roots feature.
        let _ = build_client();
    }

    #[test]
    fn test_looks_like_pem() {
        assert!(looks_like_pem(TEST_CA_PEM));
        assert!(looks_like_pem(
            b"# comment\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        ));
        assert!(!looks_like_pem(b""));
        assert!(!looks_like_pem(b"not a certificate"));
        assert!(!looks_like_pem(b"-----BEGIN PRIVATE KEY-----\n"));
    }
}
