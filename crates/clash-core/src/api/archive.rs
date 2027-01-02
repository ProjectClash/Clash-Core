//! Fetches the files of a web page, which come as one archive.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use std::{fs, io};

use miniz_oxide::inflate::decompress_to_vec_with_limit;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use crate::gzip;
use crate::tunnel::{Hub, Tunnel};

/// How long the archive may take.
const PATIENCE: Duration = Duration::from_secs(90);
/// How long it may be, and how long its files may be together.
const LARGEST: usize = 128 << 20;
const LARGEST_WHOLE: usize = 512 << 20;

/// Where the files belong.
fn place(tunnel: &Tunnel) -> PathBuf {
    let (config, profile) = (tunnel.config(), &tunnel.config().profile);
    let folder = match &*profile.external_ui {
        "" => "ui",
        folder => folder,
    };
    let folder = config.home.join(folder);
    match &*profile.external_ui_name {
        "" => folder,
        name => folder.join(name),
    }
}

/// Fetches the archive that the profile names, and puts its files in the place of the old ones.
///
/// # Errors
/// Returns why there are no new ones. Then the old ones stay.
pub async fn fetch(tunnel: &Arc<Tunnel>) -> Result<(), String> {
    let url = &tunnel.config().profile.external_ui_url;
    let answer = timeout(PATIENCE, tunnel.get(url, "", Vec::new(), LARGEST)).await;
    let answer = answer.unwrap_or_else(|_| Err("context deadline exceeded".to_owned()));
    let answer = answer.map_err(|why| format!("can't download file: {why}"))?;
    let (home, place) = (tunnel.config().home.clone(), place(tunnel));
    let put = tokio::task::spawn_blocking(move || put(&answer.body, &home, &place)).await;
    put.map_err(|why| why.to_string())?
}

fn put(archive: &[u8], home: &Path, place: &Path) -> Result<(), String> {
    let part = home.join("downloadUI.tmp");
    // One that was left behind is of no use, and there may be none.
    let _ = fs::remove_dir_all(&part);
    let moved = unpack(archive, &part)
        .map_err(|why| format!("can't extract compressed file: {why}"))
        .and_then(|()| swap(&part, place).map_err(|why| format!("move UI folder failed: {why}")));
    let _ = fs::remove_dir_all(&part);
    moved
}

/// Puts what is in one folder in the place of what is in another. A folder that stands alone in it is left out.
fn swap(from: &Path, to: &Path) -> io::Result<()> {
    let list = |folder: &Path| fs::read_dir(folder)?.collect::<io::Result<Vec<_>>>();
    let mut new = list(from)?;
    if let [only] = &*new
        && only.file_type()?.is_dir()
    {
        new = list(&only.path())?;
    }
    fs::create_dir_all(to)?;
    for old in list(to)? {
        if old.file_type()?.is_dir() {
            fs::remove_dir_all(old.path())?;
        } else {
            fs::remove_file(old.path())?;
        }
    }
    for one in new {
        fs::rename(one.path(), to.join(one.file_name()))?;
    }
    Ok(())
}

/// Writes the files of an archive into a folder.
fn unpack(archive: &[u8], folder: &Path) -> Result<(), String> {
    let files = match archive {
        [0x50, 0x4b, 3, 4, ..] => unzip(archive),
        [0x1f, 0x8b, ..] => {
            untar(&gzip::read(archive, LARGEST_WHOLE).ok_or("gzip: invalid header")?)
        }
        _ => return Err("unknown or unsupported file type".to_owned()),
    };
    let files = files.ok_or("the archive is broken")?;
    fs::create_dir_all(folder).map_err(|why| why.to_string())?;
    for (name, bytes) in files {
        let path = Path::new(&name);
        let is_inside = path
            .components()
            .all(|part| matches!(part, Component::Normal(_) | Component::CurDir));
        if !is_inside {
            return Err(format!("invalid file path: {name}"));
        }
        let path = folder.join(path);
        let written = match bytes {
            None => fs::create_dir_all(&path),
            Some(bytes) => (path.parent().map_or(Ok(()), fs::create_dir_all))
                .and_then(|()| fs::write(&path, bytes)),
        };
        written.map_err(|why| why.to_string())?;
    }
    Ok(())
}

/// A file with its name, or a folder if there are no bytes.
type Entry = (String, Option<Vec<u8>>);

fn little<const N: usize>(bytes: &[u8], at: usize) -> Option<usize> {
    let bytes = bytes.get(at..)?.get(..N)?;
    Some(
        bytes
            .iter()
            .rev()
            .fold(0, |all, byte| all << 8 | usize::from(*byte)),
    )
}

/// Reads a ZIP archive. Gives nothing if it is broken, or larger than such a page is.
fn unzip(archive: &[u8]) -> Option<Vec<Entry>> {
    const END: &[u8] = &[0x50, 0x4b, 5, 6];
    const ENTRY: &[u8] = &[0x50, 0x4b, 1, 2];
    const FILE: &[u8] = &[0x50, 0x4b, 3, 4];
    let end = archive.windows(4).rposition(|four| four == END)?;
    let (count, mut at) = (
        little::<2>(archive, end + 10)?,
        little::<4>(archive, end + 16)?,
    );
    let (mut files, mut room) = (Vec::with_capacity(count), LARGEST_WHOLE);
    for _ in 0..count {
        let entry = archive.get(at..)?;
        if !entry.starts_with(ENTRY) {
            return None;
        }
        let field = |at| little::<2>(entry, at);
        let (method, packed, size) = (field(10)?, little::<4>(entry, 20)?, little::<4>(entry, 24)?);
        let (name, more, note) = (field(28)?, field(30)?, field(32)?);
        let (mode, start) = (little::<4>(entry, 38)? >> 16, little::<4>(entry, 42)?);
        let name_bytes = entry.get(46..)?.get(..name)?;
        at += 46 + name + more + note;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        if name.ends_with('/') {
            files.push((name, None));
            continue;
        }
        if mode & 0o170_000 == 0o120_000 {
            // A link could lead anywhere.
            continue;
        }
        let file = archive.get(start..).filter(|file| file.starts_with(FILE))?;
        let start = 30 + little::<2>(file, 26)? + little::<2>(file, 28)?;
        let bytes = file.get(start..)?.get(..packed)?;
        room = room.checked_sub(size)?;
        let bytes = match method {
            0 => bytes.to_vec(),
            8 => decompress_to_vec_with_limit(bytes, size).ok()?,
            _ => return None,
        };
        files.push((name, Some(bytes).filter(|bytes| bytes.len() == size)));
        files.last()?.1.as_ref()?;
    }
    Some(files)
}

fn untar(archive: &[u8]) -> Option<Vec<Entry>> {
    const BLOCK: usize = 512;
    let text = |bytes: &[u8]| {
        let end = bytes
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    };
    let (mut files, mut at, mut long) = (Vec::new(), 0, None);
    while let Some(head) = archive.get(at..at + BLOCK) {
        if head.iter().all(|byte| *byte == 0) {
            return Some(files);
        }
        let size = usize::from_str_radix(text(&head[124..136]).trim(), 8).ok()?;
        let bytes = archive.get(at + BLOCK..)?.get(..size)?;
        at += BLOCK + size.next_multiple_of(BLOCK);
        let own = match (&*text(&head[345..500]), text(&head[..100])) {
            (prefix, name) if head[257..262] == *b"ustar" && !prefix.is_empty() => {
                format!("{prefix}/{name}")
            }
            (_, name) => name,
        };
        match head[156] {
            b'L' => long = Some(text(bytes)),
            b'x' => {
                let lines = String::from_utf8_lossy(bytes).into_owned();
                let path = lines
                    .lines()
                    .find_map(|line| line.split_once(" path=").map(|(_, path)| path.to_owned()));
                long = path.or(long);
            }
            b'0' | 0 => files.push((long.take().unwrap_or(own), Some(bytes.to_vec()))),
            b'5' => files.push((long.take().unwrap_or(own), None)),
            _ => long = None,
        }
    }
    Some(files)
}

impl Hub {
    /// Fetches the files of the web page if there are none yet.
    pub(super) fn fetch_pages(self: &Arc<Self>, tasks: &mut JoinSet<()>, folder: PathBuf) {
        let hub = Arc::downgrade(self);
        tasks.spawn(async move {
            loop {
                let Some(tunnel) = hub.upgrade().map(|hub| hub.now()) else {
                    return;
                };
                if tunnel.is_loaded() {
                    let place = place(&tunnel);
                    let is_there =
                        fs::read_dir(&place).is_ok_and(|mut files| files.next().is_some());
                    if is_there || !place.starts_with(&folder) {
                        return tunnel
                            .log
                            .info(|| "UI already exists, skip downloading".to_owned());
                    }
                    tunnel.log.info(|| "External UI downloading ...".to_owned());
                    if let Err(why) = fetch(&tunnel).await {
                        tunnel.log.error(|| format!("Error downloading UI: {why}"));
                    }
                    return;
                }
                drop(tunnel);
                sleep(Duration::from_millis(100)).await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{put, unpack};
    use std::fs;

    /// A ZIP archive of files that are stored or packed.
    fn zip(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let (mut out, mut list) = (Vec::new(), Vec::new());
        for (name, bytes, is_packed) in files {
            let packed = if *is_packed {
                miniz_oxide::deflate::compress_to_vec(bytes, 6)
            } else {
                bytes.to_vec()
            };
            let mut common = vec![
                20,
                0,
                0,
                0,
                if *is_packed { 8 } else { 0 },
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            common.extend((packed.len() as u32).to_le_bytes());
            common.extend((bytes.len() as u32).to_le_bytes());
            common.extend((name.len() as u16).to_le_bytes());
            common.extend([0, 0]);
            let start = out.len() as u32;
            out.extend([0x50, 0x4b, 3, 4]);
            out.extend(&common);
            out.extend(name.as_bytes());
            out.extend(&packed);
            list.extend([0x50, 0x4b, 1, 2, 20, 0]);
            list.extend(&common);
            list.extend([0; 10]);
            list.extend(start.to_le_bytes());
            list.extend(name.as_bytes());
        }
        let (start, count) = (out.len() as u32, files.len() as u16);
        let length = list.len() as u32;
        out.extend(list);
        out.extend([0x50, 0x4b, 5, 6, 0, 0, 0, 0]);
        out.extend([count.to_le_bytes(), count.to_le_bytes()].concat());
        out.extend(length.to_le_bytes());
        out.extend(start.to_le_bytes());
        out.extend([0, 0]);
        out
    }

    fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, bytes) in files {
            let mut head = [0; 512];
            head[..name.len()].copy_from_slice(name.as_bytes());
            head[124..135].copy_from_slice(format!("{:011o}", bytes.len()).as_bytes());
            head[156] = b'0';
            out.extend(head);
            out.extend(*bytes);
            out.resize(out.len().next_multiple_of(512), 0);
        }
        out.extend([0; 1024]);
        let mut whole = vec![0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3];
        whole.extend(b"name\0");
        whole.extend(miniz_oxide::deflate::compress_to_vec(&out, 6));
        whole.extend([0; 8]);
        whole
    }

    #[test]
    fn a_page_takes_the_place_of_the_old_one() {
        let home = std::env::temp_dir().join(format!("clash-core-pages-{}", std::process::id()));
        let place = home.join("ui/x");
        fs::create_dir_all(place.join("old")).unwrap();
        fs::write(place.join("gone.html"), "gone").unwrap();
        let long = b"a page ".repeat(1000);
        let one = zip(&[
            ("top/", b"", false),
            ("top/index.html", &long, true),
            ("top/a/b.js", b"b", false),
        ]);
        put(&one, &home, &place).unwrap();
        assert_eq!(fs::read(place.join("index.html")).unwrap(), long);
        assert_eq!(fs::read(place.join("a/b.js")).unwrap(), b"b");
        assert!(!place.join("gone.html").exists() && !place.join("old").exists());
        put(&tar(&[("index.html", b"2"), ("c/d", b"3")]), &home, &place).unwrap();
        assert_eq!(fs::read(place.join("index.html")).unwrap(), b"2");
        assert_eq!(fs::read(place.join("c/d")).unwrap(), b"3");
        // What is of no use leaves the old one there, and nothing beside it.
        for broken in [
            &b"nonsense"[..],
            &one[..one.len() - 30],
            &one[..200],
            &[0x1f, 0x8b, 8],
        ] {
            assert!(put(broken, &home, &place).is_err());
        }
        assert_eq!(fs::read(place.join("index.html")).unwrap(), b"2");
        assert!(!home.join("downloadUI.tmp").exists());
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn no_file_gets_out_of_its_folder() {
        let folder = std::env::temp_dir().join(format!("clash-core-out-{}", std::process::id()));
        for name in ["../evil", "/tmp/evil", "a/../../evil"] {
            let why = unpack(&zip(&[(name, b"x", false)]), &folder).unwrap_err();
            assert_eq!(why, format!("invalid file path: {name}"));
        }
        let _ = fs::remove_dir_all(folder);
    }
}
