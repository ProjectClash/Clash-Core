//! The files of a web page that steers the core.

use std::path::Path;

use super::http::{Reply, Whole};
use crate::http1::Head;
use crate::time;

/// What a file is, by the end of its name.
fn kind(name: &str) -> &'static str {
    let end = name
        .rsplit_once('.')
        .map_or("", |(_, end)| end)
        .to_lowercase();
    match &*end {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        "xml" => "text/xml; charset=utf-8",
        "txt" | "md" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn elsewhere(status: u16, place: &str) -> Reply {
    let mut answer = Whole::empty(status);
    answer.fields.push(("Location", place.to_owned()));
    answer.into()
}

/// Answers with a file. `rest` is what stands behind `/ui`.
pub async fn page(folder: &Path, rest: &[&str], head: &Head) -> Reply {
    let nothing = || {
        let mut nothing = Whole::text(404, "404 page not found\n");
        nothing
            .fields
            .push(("X-Content-Type-Options", "nosniff".to_owned()));
        nothing.into()
    };
    let [between @ .., last] = rest else {
        return elsewhere(307, "/ui/");
    };
    // A name that means another folder leads out of this one.
    let is_plain =
        |name: &&str| !matches!(*name, "" | "." | "..") && !name.contains(['/', '\\', '\0']);
    if !between.iter().all(is_plain) || !(last.is_empty() || is_plain(last)) {
        return nothing();
    }
    if *last == "index.html" {
        return elsewhere(301, "./");
    }
    let mut path = folder.to_owned();
    path.extend(between);
    path.push(if last.is_empty() { "index.html" } else { last });
    let opened = tokio::fs::File::open(&path).await;
    let Ok(file) = opened else {
        return nothing();
    };
    let Ok(about) = file.metadata().await else {
        return nothing();
    };
    if about.is_dir() {
        return elsewhere(301, &format!("{last}/"));
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut answer = Whole::bytes(200, kind(&name), Vec::new());
    if let Ok(changed) = about.modified() {
        let changed = time::for_http(changed);
        if head.get("If-Modified-Since") == changed {
            let mut same = Whole::empty(304);
            same.fields.push(("Last-Modified", changed));
            return same.into();
        }
        answer.fields.push(("Last-Modified", changed));
    }
    Reply::File(answer, file, about.len())
}
