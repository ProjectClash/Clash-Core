//! What a tunnel device of the system lets through, with next to nothing around it.
//!
//! A program sends to itself through the device. The other end of its connection is here, and is as little of TCP as can
//! be: it keeps no bytes, and looks at no more than it has to. So whatever a real one does comes on top of this.
//!
//! Of the bytes, nothing is done with them (`bare`), or the sum of each packet is added up as well (`walked`), or each
//! packet is encrypted with AES-128-GCM before that, too (`sealed`), which takes as long as to decrypt it,
//! or that with another library (`quick`), or by other threads (`helped1`, `helped2`).
//! `helped1x8` is that with eight connections at once.
//!
//! `sudo limits [SIZES [PACKETS IN A CALL [SECONDS [ROUNDS]]]]` measures them in turn, such as `sudo limits 1500,4064 1,32
//! 3 5`, and `limits ciphers` only what encrypts. Only for macOS. Nothing else should run.

use std::ffi::{c_char, c_int};
use std::io::Error;
use std::process::Command;
use std::sync::atomic::Ordering::Relaxed;
use std::thread::{sleep, spawn};
use std::time::Duration;

use limits::*;

/// Opens a device and gives its name.
fn open() -> (c_int, String) {
    #[repr(C)]
    struct Info {
        id: u32,
        name: [u8; 96],
    }
    let fail = |what: &str| -> ! { panic!("{what}: {}", Error::last_os_error()) };
    let mut info = Info { id: 0, name: [0; 96] };
    let name = b"com.apple.net.utun_control";
    info.name[..name.len()].copy_from_slice(name);
    // SAFETY: all pointers are to values that live here, with their lengths.
    unsafe {
        let device = socket(32, 2, 2);
        if device < 0 || ioctl(device, 0xc064_4e03, &raw mut info) != 0 {
            fail("no device");
        }
        // Its length and family, the kind, the number of the control, and any unit.
        let address: [u32; 8] = [32 | 32 << 8 | 2 << 16, info.id, 0, 0, 0, 0, 0, 0];
        if connect(device, (&raw const address).cast(), 32) != 0 {
            fail("no unit");
        }
        let (mut name, mut length) = ([0_u8; 32], 32_u32);
        if getsockopt(device, 2, 2, (&raw mut name).cast(), &raw mut length) != 0 {
            fail("no name");
        }
        if let Err(why) = prepare(device) {
            eprintln!("not made ready: {why}");
        }
        let name = std::ffi::CStr::from_ptr(name.as_ptr().cast::<c_char>());
        (device, name.to_string_lossy().into_owned())
    }
}

fn one(words: &[String]) {
    let (mtu, batch): (usize, usize) = (words[0].parse().unwrap(), words[1].parse().unwrap());
    let is_down = words[2] == "down";
    // Behind an x is how many connections there are.
    let (name, connections) = words[3].split_once('x').unwrap_or((&words[3], "1"));
    let connections: usize = connections.parse().unwrap();
    let work = match name {
        "bare" => Work::Nothing,
        "walked" => Work::Sums,
        "sealed" => Work::Ring,
        "quick" => Work::AwsLc,
        _ => Work::Ring,
    };
    let helpers = name.strip_prefix("helped").map_or(0, |count| count.parse().unwrap());
    let plan = Plan {
        mtu,
        batch,
        acks: batch,
        is_down,
        is_urgent: false,
        work,
        helpers,
        scale: scale(connections),
    };
    let seconds: f64 = words[4].parse().unwrap();
    let (device, name) = open();
    let text = |ip: [u8; 4]| std::net::Ipv4Addr::from(ip).to_string();
    let size = mtu.to_string();
    let set = Command::new("/sbin/ifconfig")
        .args([&name, &text(PROGRAM), &text(OTHER), "mtu", &size, "up"])
        .status();
    assert!(set.expect("ifconfig").success(), "the device does not take {mtu}");
    spawn(move || answer(device, plan));
    let _ends: Vec<_> = (0..connections)
        .map(|_| carry(is_down, 0).expect("a connection"))
        .collect();
    sleep(Duration::from_secs(1));
    // SAFETY: it takes a number and gives one.
    let all = || unsafe { clock_gettime_nsec_np(WHOLE_PROGRAM) };
    let (carried, worked) = (CARRIED.load(Relaxed), all());
    let (came, calls) = (CAME.load(Relaxed), CALLS.load(Relaxed));
    STAGE.store(1, Relaxed);
    sleep(Duration::from_secs_f64(seconds));
    STAGE.store(2, Relaxed);
    let (carried, worked) = ((CARRIED.load(Relaxed) - carried) as f64, (all() - worked) as f64);
    let each = (CAME.load(Relaxed) - came) as f64 / (CALLS.load(Relaxed) - calls).max(1) as f64;
    sleep(Duration::from_millis(100));
    let busy = BUSY.load(Relaxed) as f64 / 1e9 / seconds;
    println!(
        "{:.2} {:.3} {:.2} {each:.1} {} {}",
        carried * 8.0 / 1e9 / seconds,
        busy / (carried / 1e9 / seconds),
        worked / 1e9 / seconds,
        AGAIN.load(Relaxed),
        FAILED.load(Relaxed),
    );
}

/// Stops everything if the kernel has little memory left for packets, before the whole machine stands still.
fn look_at_memory() {
    let out = Command::new("/usr/sbin/netstat").arg("-m").output().expect("netstat");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = text
        .lines()
        .find(|line| line.contains("allocated to network"))
        .unwrap_or_default();
    let taken: u64 = line
        .split_whitespace()
        .next()
        .and_then(|word| word.parse().ok())
        .unwrap_or(u64::MAX);
    if taken > 600_000 {
        println!("stopped: {line}");
        std::process::exit(1);
    }
}

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if words.first().is_some_and(|word| word == "ciphers") {
        return print!("{}", ciphers::all(&[1_400, 4_000, 16_000, 32_000, 65_000], 40));
    }
    if words.len() == 5 {
        return one(&words);
    }
    // Without words all there is, and with words the sizes, the packets in a call, the seconds and the rounds.
    let list = |at: usize, usual: &str| -> Vec<String> {
        let text = words.get(at).map_or(usual, |text| text);
        text.split(',').map(str::to_owned).collect()
    };
    let (sizes, batches) = (list(0, "1500,4064,8192,16000,32000,65535"), list(1, "1,8,32,64"));
    let (seconds, rounds) = (list(2, "3").concat(), list(3, "5").concat());
    let mut all = Vec::new();
    for way in ["down", "up"] {
        for size in &sizes {
            for batch in &batches {
                all.push([size, batch, way, "bare", &seconds]);
            }
            for work in ["sealed", "helped1", "helped2", "helped1x8"] {
                all.push([size, &batches[batches.len() - 1], way, work, &seconds]);
            }
        }
    }
    let program = std::env::current_exe().expect("a place");
    let mut found = vec![Vec::new(); all.len()];
    // One after the other, and not one three times, so that a slow minute does not hit one alone.
    for _ in 0..rounds.parse().expect("a number of rounds") {
        for (words, found) in all.iter().zip(&mut found) {
            let out = Command::new(&program).args(words).output().expect("itself");
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            println!(
                "{} | {} {}",
                words.join(" "),
                text.trim(),
                said.trim().replace('\n', "; ")
            );
            look_at_memory();
            if out.status.success() {
                found.push(
                    text.split_whitespace()
                        .map(|word| word.parse::<f64>().unwrap())
                        .collect::<Vec<_>>(),
                );
            }
        }
    }
    println!(
        "way mtu batch sum | Gbit/s (least-most) | s/GB of this end | cores in all | packets a read | again | no room"
    );
    for (words, mut found) in all.iter().zip(found) {
        found.sort_by(|one, other| one[0].total_cmp(&other[0]));
        let [mtu, batch, way, sum, _] = words;
        let (Some(least), Some(most), Some(usual)) = (found.first(), found.last(), found.get(found.len() / 2)) else {
            println!("{way} {mtu} {batch} {sum} | nothing");
            continue;
        };
        let [speed, cost, cores, each, again, failed] = usual[..] else {
            continue;
        };
        println!(
            "{way:4} {mtu:5} {batch:2} {sum:9} | {speed:6.2} ({:.2}-{:.2}) | {cost:.3} | {cores:.2} | {each:.1} | {again} | {failed}",
            least[0], most[0],
        );
    }
}
