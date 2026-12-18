//! Rusterfold command line. Normally started from the Explorer right-click menu.

use anyhow::{bail, Context, Result};
use rusterfold::{
    fsutil::show,
    install,
    ops::{self, LockOptions},
    vault::VaultError,
};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Write},
    path::PathBuf,
};
use zeroize::Zeroizing;

const USAGE: &str = "\
Rusterfold - lock a folder with a password

USAGE
  rusterfold --install            add the right-click menu entries (current user only)
  rusterfold --uninstall          remove them again
  rusterfold --lock <folder>      pack the folder into one encrypted vault file
  rusterfold --unlock <folder>    unpack it again

OPTIONS
  --wipe        when locking, overwrite the original files with zeros before deleting them
                (best effort only; see README)
  --no-pause    do not wait for Enter at the end

Administrator rights are NOT needed and NOT requested.";

enum Command {
    Install,
    Uninstall,
    Lock(PathBuf),
    Unlock(PathBuf),
    Help,
}

struct Cli {
    command: Command,
    wipe: bool,
    pause: bool,
}

fn parse(args: Vec<OsString>) -> Result<Cli> {
    let mut wipe = false;
    let mut pause = true;
    let mut verb: Option<String> = None;
    let mut path: Option<PathBuf> = None;
    for a in args {
        match a.to_str() {
            Some("--wipe") => wipe = true,
            Some("--no-pause") => pause = false,
            Some("--help" | "-h" | "/?") => verb = Some("help".into()),
            Some(v @ ("--install" | "--uninstall" | "--lock" | "--unlock")) => {
                verb = Some(v.trim_start_matches("--").into())
            }
            Some(other) if other.starts_with("--") => bail!("unknown option {other}\n\n{USAGE}"),
            _ => {
                if path.is_some() {
                    bail!("only one folder can be given\n\n{USAGE}");
                }
                // A folder path ending in a backslash, written as "D:\", reaches us as `D:"`.
                let text = a.to_string_lossy();
                path = Some(PathBuf::from(text.trim_end_matches('"')));
            }
        }
    }
    let command = match (verb.as_deref(), path) {
        (Some("install"), None) => Command::Install,
        (Some("uninstall"), None) => Command::Uninstall,
        (Some("lock"), Some(p)) => Command::Lock(p),
        (Some("unlock"), Some(p)) => Command::Unlock(p),
        (None, None) | (Some("help"), _) => Command::Help,
        _ => bail!("missing or unexpected folder argument\n\n{USAGE}"),
    };
    Ok(Cli { command, wipe, pause })
}

fn main() {
    let cli = match parse(std::env::args_os().skip(1).collect()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e:#}");
            std::process::exit(2);
        }
    };
    let result = match &cli.command {
        Command::Help => {
            println!("{USAGE}");
            Ok(())
        }
        Command::Install => install::install(),
        Command::Uninstall => install::uninstall(),
        Command::Lock(p) => cmd_lock(p, cli.wipe),
        Command::Unlock(p) => cmd_unlock(p),
    };
    let code = match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("\nERROR: {e:#}");
            1
        }
    };
    let interactive = matches!(cli.command, Command::Lock(_) | Command::Unlock(_));
    if cli.pause && interactive && io::stdin().is_terminal() {
        print!("\nPress Enter to close this window...");
        let _ = io::stdout().flush();
        let _ = io::stdin().read_line(&mut String::new());
    }
    std::process::exit(code);
}

fn read_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_owned())
}

fn ask_password(prompt: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(
        rpassword::prompt_password(prompt).context("cannot read the password")?,
    ))
}

fn choose_new_password() -> Result<Zeroizing<String>> {
    for _ in 0..5 {
        let first = ask_password("Step 1/4 - choose a password (typing is hidden): ")?;
        if let Err(e) = ops::check_password(&first) {
            println!("  {e}\n");
            continue;
        }
        let second = ask_password("Step 2/4 - type the same password again: ")?;
        if *first != *second {
            println!("  The two passwords are different. Try again.\n");
            continue;
        }
        return Ok(first);
    }
    bail!("too many unsuccessful attempts")
}

/// Step 3: the person must be able to type the password a third time, now that they have read
/// the warning. This catches a password that was typed twice the same *wrong* way by habit.
fn reenter_password(expected: &str) -> Result<()> {
    for attempt in 1..=3 {
        let again = ask_password("Step 3/4 - enter the password one last time, to prove you remember it: ")?;
        if again.as_str() == expected {
            return Ok(());
        }
        println!("  That is not the same password ({attempt}/3).\n");
    }
    bail!("the password was not repeated correctly - nothing was changed")
}

fn cmd_lock(path: &std::path::Path, wipe: bool) -> Result<()> {
    let root = ops::prepare_root(path)?;
    let (scan, notes) = ops::preflight_lock(&root)?;
    for n in &notes {
        println!("{n}");
    }
    println!("Folder:   {}", show(&root));
    println!(
        "Contents: {} files, {} folders, {}",
        scan.files,
        scan.dirs,
        ops::human_bytes(scan.bytes)
    );
    println!("Close every program that uses files in this folder before you continue.\n");

    let password = choose_new_password()?;
    println!();
    println!("There is NO way to get your data back without this password - no reset, no backdoor.");
    reenter_password(&password)?;
    println!();
    if read_line("Step 4/4 - type YES to lock the folder: ")? != "YES" {
        bail!("cancelled - nothing was changed");
    }

    println!("\nLocking (this takes a moment; your files stay untouched until the vault is verified)...");
    let opts = LockOptions {
        wipe,
        show_progress: true,
        ..LockOptions::default()
    };
    let report = ops::lock_folder(&root, &password, &opts)?;
    for n in &report.notes {
        println!("{n}");
    }
    println!("\nDONE. {} files are now inside Rusterfold.vault, encrypted.", report.files);
    println!("To open the folder again, right-click it and choose \"Unlock Folder\".");
    Ok(())
}

fn cmd_unlock(path: &std::path::Path) -> Result<()> {
    let root = ops::prepare_root(path)?;
    println!("Folder: {}", show(&root));
    for attempt in 1..=3 {
        let password = ask_password("Password (typing is hidden): ")?;
        println!("\nUnlocking...");
        match ops::unlock_folder(&root, &password, true) {
            Ok(report) => {
                for n in &report.notes {
                    println!("{n}");
                }
                println!(
                    "\nDONE. {} files ({}) are back in the folder. The vault was removed;",
                    report.files,
                    ops::human_bytes(report.bytes)
                );
                println!("choose \"Set Folder Password\" again to re-lock it.");
                return Ok(());
            }
            Err(e) if e.downcast_ref::<VaultError>() == Some(&VaultError::WrongPassword) => {
                println!("\n{e}");
                if attempt < 3 {
                    println!("Try again ({attempt}/3).\n");
                }
            }
            Err(e) => return Err(e),
        }
    }
    bail!("wrong password three times - nothing was changed")
}
