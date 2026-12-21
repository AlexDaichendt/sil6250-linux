// SPDX-License-Identifier: GPL-2.0
//! Capture diagnostic: handshake + firmware version + capture attempts with
//! verbose engine logging. Stop the daemon first, then run as root:
//!
//!   systemctl stop sil6250d
//!   cargo build -p sil6250 --example capdiag
//!   sudo target/debug/examples/capdiag /dev/sil6250 5 [detect|nodetect] [OUTDIR] \
//!       2>capdiag-trace.txt | tee capdiag.txt
//!
//! detect   (default) normal path: wait for the finger via cmd 0x11, then image.
//! nodetect skip cmd 0x11: grab one image with the finger off and one with it
//!          on, print the raw cmd 0x11 state each time, and save the images
//!          as PGM in OUTDIR, a new directory readable only by its owner
//!          (default /tmp/capdiag-PID). Tells a broken finger poll apart
//!          from a broken image path.
//!
//! Report on stdout; raw mailbox trace on stderr.

use std::fs::{DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::thread::sleep;
use std::time::{Duration, Instant};

use sil6250::{Engine, Frame, IMG_H, IMG_SIZE, IMG_W};

fn stats(img: &[u8; IMG_SIZE]) -> String {
    let (mn, mx) = img
        .iter()
        .fold((255u8, 0u8), |(a, b), &p| (a.min(p), b.max(p)));
    let mean = img.iter().map(|&p| p as f64).sum::<f64>() / img.len() as f64;
    let var = img.iter().map(|&p| (p as f64 - mean).powi(2)).sum::<f64>() / img.len() as f64;
    let q = Frame::from_raw(img).quality();
    format!(
        "quality={q:.3} min={mn} max={mx} mean={mean:.1} stddev={:.1}",
        var.sqrt()
    )
}

fn save_pgm(dir: &str, name: &str, img: &[u8; IMG_SIZE]) {
    let path = format!("{dir}/{name}.pgm");
    // Raw fingerprint images, written as root: never follow or reuse an
    // existing file, and keep them private.
    match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
        Ok(mut f) => {
            let _ = write!(f, "P5\n{IMG_W} {IMG_H}\n255\n");
            let _ = f.write_all(img);
            println!("  saved {path}");
        }
        Err(e) => println!("  could not save {path}: {e}"),
    }
}

fn countdown(msg: &str, secs: u64) {
    println!("{msg}");
    for s in (1..=secs).rev() {
        print!("  {s}... ");
        let _ = std::io::stdout().flush();
        sleep(Duration::from_secs(1));
    }
    println!();
}

fn main() {
    let mut args = std::env::args().skip(1);
    let dev = args.next().unwrap_or_else(|| "/dev/sil6250".into());
    let n: u32 = args.next().and_then(|s| s.parse().ok()).unwrap_or(5);
    let mode = args.next().unwrap_or_else(|| "detect".into());
    let outdir = args
        .next()
        .unwrap_or_else(|| format!("/tmp/capdiag-{}", std::process::id()));
    if mode == "nodetect" {
        if let Err(err) = DirBuilder::new().mode(0o700).create(&outdir) {
            println!("create {outdir}: ERROR {err} (it must not exist yet)");
            std::process::exit(1);
        }
    }

    let mut e = match Engine::open(&dev) {
        Ok(e) => e,
        Err(err) => {
            println!("open {dev}: ERROR {err}");
            std::process::exit(1);
        }
    };
    e.set_verbose(true);

    match e.drain_pending() {
        Ok(n) => println!("stale responses drained: {n}"),
        Err(err) => println!("drain: ERROR {err}"),
    }

    let t = Instant::now();
    match e.handshake() {
        Ok(()) => println!("handshake: OK ({} ms)", t.elapsed().as_millis()),
        Err(err) => {
            println!("handshake: ERROR {err} ({} ms)", t.elapsed().as_millis());
            for a in e.handshake_attempts() {
                println!(
                    "  attempt key={} provisioned={} error={:?}",
                    a.key_name, a.provisioned, a.error
                );
            }
            std::process::exit(2);
        }
    }

    match e.firmware_version() {
        Ok(v) => println!("firmware: {}.{}.{}.{}", v[0], v[1], v[2], v[3]),
        Err(err) => println!("firmware: ERROR {err}"),
    }

    if mode == "nodetect" {
        for i in 1..=n {
            countdown(&format!("\n[{i}/{n}] do NOT touch the sensor"), 2);
            println!("  cmd 0x11 state, no finger: {:?}", e.poll_state());
            match e.capture_frame_nodetect() {
                Ok(img) => {
                    println!("  no finger: {}", stats(&img));
                    save_pgm(&outdir, &format!("r{i}-no-finger"), &img);
                }
                Err(err) => println!("  no finger: ERROR {err}"),
            }
            countdown(
                &format!("[{i}/{n}] rest your finger on the sensor and keep it there"),
                3,
            );
            println!("  cmd 0x11 state, finger: {:?}", e.poll_state());
            match e.capture_frame_nodetect() {
                Ok(img) => {
                    println!("  finger: {}", stats(&img));
                    save_pgm(&outdir, &format!("r{i}-finger"), &img);
                }
                Err(err) => println!("  finger: ERROR {err}"),
            }
            println!("  cmd 0x11 state, after capture: {:?}", e.poll_state());
            println!("  you can lift your finger");
        }
        return;
    }

    for i in 1..=n {
        println!("\n[{i}/{n}] place your finger on the sensor (8 s)...");
        let t = Instant::now();
        match e.capture_frame(8000) {
            Ok(img) => println!(
                "  capture OK in {} ms: {}",
                t.elapsed().as_millis(),
                stats(&img)
            ),
            Err(err) => println!("  capture ERROR in {} ms: {err}", t.elapsed().as_millis()),
        }
        println!("  lift your finger...");
        let up = e.wait_finger_up(4000);
        println!("  finger up: {up}");
    }
}
